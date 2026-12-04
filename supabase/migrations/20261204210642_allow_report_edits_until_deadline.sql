CREATE OR REPLACE FUNCTION public.kpi_report_action(p_action text, p_year integer, p_month integer, p_employee integer DEFAULT NULL::integer, p_id bigint DEFAULT NULL::bigint, p_entry jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb:=public.kpi_access(); r text:=access->>'role'; eid integer; st text; entry public.activity_logs; rid bigint;
begin
if not engineering_access.has_report_permission(access,'own_entry') then raise exception 'دسترسی به فرم مجاز نیست.' using errcode='42501'; end if;
eid:=case when r='admin' then p_employee else (access->>'employee_id')::integer end;
if eid is null or (p_employee is not null and p_employee<>eid) or (p_action='reopen' and r<>'admin') then raise exception 'این عملیات مجاز نیست.' using errcode='42501'; end if;
if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 or p_action is null or p_action not in ('save','delete','submit','reopen') then raise exception 'دوره یا عملیات نامعتبر است.' using errcode='22023'; end if;
insert into public.monthly_submissions(employee_id,period_year,period_month,status) values (eid,p_year,p_month,'draft') on conflict(employee_id,period_year,period_month) do nothing;
select s.status into st from public.monthly_submissions s where s.employee_id=eid and s.period_year=p_year and s.period_month=p_month for update;
if p_action='reopen' then
if st not in ('submitted','pending_review') then raise exception 'فقط گزارش ارسال‌شده قابل بازگشایی است.' using errcode='22023'; end if;
delete from engineering_access.activity_review_decisions d using public.activity_logs l
where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month);
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null,rejection_reason=null where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','draft'); end if;
if p_action='submit' then
if st in ('submitted','pending_review') then
  raise exception 'این گزارش قبلاً ارسال یا ثبت نهایی شده است.' using errcode='22023';
end if;
if exists(select 1 from engineering_access.hour_exception_requests r
  where (employee_id,period_year,period_month)=(eid,p_year,p_month) and state='pending') then
  raise exception 'پیش از ارسال گزارش، درخواست‌های استثنای نفرساعت این دوره باید تعیین تکلیف شوند.' using errcode='22023';
end if;
if not exists(select 1 from public.activity_logs where employee_id=eid and period_year=p_year and period_month=p_month) then raise exception 'ابتدا حداقل یک فعالیت ثبت کنید.' using errcode='22023'; end if;
if exists(select 1 from engineering_access.activity_review_decisions d join public.activity_logs l on l.id=d.activity_log_id
  where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and d.decision='rejected'
    and l.updated_at is not distinct from d.reviewed_updated_at) then
  raise exception 'پیش از ارسال دوباره، همهٔ ردیف‌های ردشده را اصلاح کنید یا در صورت ثبت اشتباه حذف کنید.' using errcode='22023';
end if;
delete from engineering_access.activity_review_decisions d using public.activity_logs l
where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and d.decision='rejected';
if ((r='head' and (access->>'employee_id')::integer=eid) or
      (r='admin' and exists(select 1 from engineering_access.members m where m.employee_id=eid and m.role='head'))) then
  update public.monthly_submissions set status='submitted',submitted_at=clock_timestamp(),approved_by=auth.uid(),review_requested_at=null,rejection_reason=null
  where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','submitted');
end if;
update public.monthly_submissions set status='pending_review',submitted_at=null,approved_by=null,review_requested_at=clock_timestamp(),rejection_reason=null
where (employee_id,period_year,period_month)=(eid,p_year,p_month);
return jsonb_build_object('status','pending_review');
end if;
perform engineering_access.assert_report_edit_deadline(access,eid,p_year,p_month);
-- Review RPCs lock the same submission row before checking its review timestamp.
-- A failed edit rolls back these changes along with the rest of the RPC.
delete from engineering_access.activity_review_decisions d using public.activity_logs l
where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month)
  and (st in ('submitted','pending_review') or l.id=p_id);
if p_action='delete' then
 delete from public.activity_logs where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
else
 entry:=jsonb_populate_record(null::public.activity_logs,p_entry);
 entry.letter_number:=nullif(regexp_replace(entry.letter_number,'^[[:space:]]+|[[:space:]]+$','','g'),'');
 entry.no_letter_number:=coalesce(entry.no_letter_number,false);
 if entry.letter_number is null and not entry.no_letter_number then
   raise exception 'شماره نامه را وارد کنید یا گزینهٔ «فاقد شماره نامه» را تیک بزنید.' using errcode='22023';
 end if;
 if entry.letter_number is not null and entry.no_letter_number then
   raise exception 'شماره نامه و گزینهٔ «فاقد شماره نامه» را هم‌زمان ثبت نکنید.' using errcode='22023';
 end if;
 if entry.activity_id is null or entry.source is null or entry.hours is null or entry.doc_count is null or (entry.hours=0 and entry.doc_count=0) or length(entry.notes)>4000 then raise exception 'اطلاعات فعالیت را بررسی کنید.' using errcode='22023'; end if;
 if p_id is null then
 insert into public.activity_logs(period_year,period_month,employee_id,source,activity_id,stakeholder_id,project_id,hours,doc_count,letter_number,no_letter_number,letter_date,notes,quality_reason) values (p_year,p_month,eid,entry.source,entry.activity_id,entry.stakeholder_id,entry.project_id,entry.hours,entry.doc_count,entry.letter_number,entry.no_letter_number,entry.letter_date,entry.notes,entry.quality_reason) returning id into rid;
 else
 update public.activity_logs set source=entry.source,activity_id=entry.activity_id,stakeholder_id=entry.stakeholder_id,project_id=entry.project_id,hours=entry.hours,doc_count=entry.doc_count,letter_number=entry.letter_number,no_letter_number=entry.no_letter_number,letter_date=entry.letter_date,notes=entry.notes,quality_reason=entry.quality_reason,updated_at=clock_timestamp() where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
 end if;
end if;
if rid is null then raise exception 'این ردیف در گزارش انتخاب‌شده یافت نشد.' using errcode='42501'; end if;
if st='pending_review' and exists (
  select 1 from public.activity_logs where (employee_id,period_year,period_month)=(eid,p_year,p_month)
) then
  update public.monthly_submissions
  set review_requested_at=greatest(clock_timestamp(),review_requested_at+interval '1 microsecond')
  where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','pending_review','previous_status',st,'id',rid);
end if;
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null
where (employee_id,period_year,period_month)=(eid,p_year,p_month);
return jsonb_build_object('status','draft','previous_status',st,'id',rid);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_request_hour_exception(p_year integer, p_month integer, p_employee integer, p_id bigint, p_entry jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  actor jsonb:=public.kpi_access();
  entry public.activity_logs;
  check_result jsonb;
  existing bigint;
  edit_version timestamptz;
  reason text;
begin
  if not engineering_access.has_report_permission(actor,'own_entry') or p_employee is null
    or ((actor->>'role') is distinct from 'admin' and p_employee is distinct from (actor->>'employee_id')::integer) then
    raise exception 'ثبت این درخواست برای شما مجاز نیست.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;
  entry:=jsonb_populate_record(null::public.activity_logs,p_entry);
  entry.employee_id:=p_employee;
  entry.period_year:=p_year;
  entry.period_month:=p_month;
  reason:=btrim(entry.quality_reason);
  if reason is null or length(reason) not between 5 and 1000 then
    raise exception 'دلیل درخواست را در ۵ تا ۱۰۰۰ کاراکتر بنویسید.' using errcode='22023';
  end if;
  if (nullif(regexp_replace(entry.letter_number,'^[[:space:]]+|[[:space:]]+$','','g'),'') is null)
      is distinct from coalesce(entry.no_letter_number,false)
    or entry.source is null or length(entry.notes)>4000 then
    raise exception 'منبع، شماره نامه و اطلاعات فعالیت را بررسی کنید.' using errcode='22023';
  end if;

  insert into public.monthly_submissions(employee_id,period_year,period_month,status)
  values(p_employee,p_year,p_month,'draft') on conflict(employee_id,period_year,period_month) do nothing;
  perform 1 from public.monthly_submissions
  where (employee_id,period_year,period_month)=(p_employee,p_year,p_month) for update;
  perform engineering_access.assert_report_edit_deadline(actor,p_employee,p_year,p_month);
  perform pg_advisory_xact_lock(p_employee,p_year*100+p_month);
  check_result:=engineering_access.inspect_entry(entry,p_id);
  if jsonb_array_length(check_result->'errors')>0 then
    raise exception '%',check_result#>>'{errors,0}' using errcode='22023';
  end if;
  if not (check_result->>'exception_required')::boolean then
    raise exception 'این ردیف به استثنا نیاز ندارد. دوباره آن را ذخیره کنید.' using errcode='22023';
  end if;
  if p_id is not null then
    select updated_at into edit_version from public.activity_logs where id=p_id;
  end if;
  select id into existing from engineering_access.hour_exception_requests r
  where (employee_id,period_year,period_month)=(p_employee,p_year,p_month)
    and edit_id is not distinct from p_id and edit_updated_at is not distinct from edit_version
    and r.state='pending' and r.entry=p_entry;
  if existing is null then
    insert into engineering_access.hour_exception_requests(employee_id,period_year,period_month,edit_id,edit_updated_at,
      activity_id,entry,hours,month_hours,requested_by)
    values(p_employee,p_year,p_month,p_id,edit_version,entry.activity_id,p_entry,entry.hours,
      (check_result->>'month_hours')::numeric,auth.uid()) returning id into existing;
  end if;
  return jsonb_build_object('id',existing,'state','pending');
end;
$function$;
