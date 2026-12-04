CREATE OR REPLACE FUNCTION engineering_access.enforce_report_deadline()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  cutoff timestamptz;
  head_finalizing boolean := false;
  actor jsonb := public.kpi_access();
begin
  if tg_op = 'UPDATE' and old.status = new.status then return new; end if;
  if tg_op='UPDATE' and new.status='submitted' and auth.uid() is not null then
    head_finalizing := coalesce(old.status in ('draft','missing')
      and new.approved_by=auth.uid() and new.review_requested_at is null
      and (((actor->>'role')='head' and (actor->>'employee_id')::integer=new.employee_id) or
      ((actor->>'role')='admin' and exists(select 1 from engineering_access.members m where m.employee_id=new.employee_id and m.role='head'))), false);
  end if;
  if new.status = 'submitted' and auth.uid() is not null and not head_finalizing then
    if tg_op <> 'UPDATE' or old.status <> 'pending_review'
      or new.approved_by is distinct from auth.uid()
      or not engineering_access.can_review_monthly_report(actor,new.employee_id)
      or not exists(select 1 from public.activity_logs l where
        (l.employee_id,l.period_year,l.period_month)=(new.employee_id,new.period_year,new.period_month))
      or exists(
        select 1 from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
        where (l.employee_id,l.period_year,l.period_month)=(new.employee_id,new.period_year,new.period_month)
          and (d.decision is distinct from 'approved' or d.reviewed_updated_at is distinct from l.updated_at)
      ) then
      raise exception 'ثبت نهایی به تأیید تک‌تک ردیف‌ها توسط رئیس واحد یا ادمین نیاز دارد.' using errcode='42501';
    end if;
  end if;
  if new.status = 'pending_review' or head_finalizing then
    perform pg_advisory_xact_lock(192780, new.period_year*100+new.period_month);
    select deadline_at into cutoff from engineering_access.report_deadlines
      where period_year=new.period_year and period_month=new.period_month;
    if actor->>'role' is distinct from 'admin' and cutoff is not null and clock_timestamp() >= cutoff
      and not (tg_op='UPDATE' and old.status='draft' and old.rejection_reason is not null) and not exists (
      select 1 from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(new.employee_id,new.period_year,new.period_month)
    ) then
      raise exception 'مهلت ارسال یا ثبت نهایی گزارش به پایان رسیده است.' using errcode='22023';
    end if;
    delete from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(new.employee_id,new.period_year,new.period_month);
  end if;
  return new;
end;
$function$;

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
if st in ('submitted','pending_review') then raise exception 'گزارش قفل است. برای بازگشایی با ادمین تماس بگیرید.' using errcode='42501'; end if;
if p_action='submit' then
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
update public.monthly_submissions set status='draft',submitted_at=null where employee_id=eid and period_year=p_year and period_month=p_month;
return jsonb_build_object('status','draft','id',rid);
end $function$;

-- Complete eligible head reports already sent through the former review path.
update public.monthly_submissions s
set status='submitted', submitted_at=clock_timestamp(), approved_by=null,
    review_requested_at=null, rejection_reason=null
where s.status='pending_review'
  and exists (select 1 from engineering_access.members m where m.employee_id=s.employee_id and m.role='head')
  and exists (select 1 from public.activity_logs l where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month))
  and not exists (
    select 1 from engineering_access.hour_exception_requests e
    where (e.employee_id,e.period_year,e.period_month)=(s.employee_id,s.period_year,s.period_month) and e.state='pending'
  )
  and not exists (
    select 1 from public.activity_logs l
    join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
    where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      and d.decision='rejected' and d.reviewed_updated_at is not distinct from l.updated_at
  );
