create table engineering_access.activity_review_decisions (
  activity_log_id bigint primary key references public.activity_logs(id) on delete cascade,
  decision text not null check (decision in ('approved','rejected')),
  reason text,
  reviewed_updated_at timestamptz,
  reviewed_by uuid not null,
  reviewed_at timestamptz not null default clock_timestamp(),
  check (decision<>'rejected' or (reason is not null and length(reason) between 1 and 1000))
);
alter table engineering_access.activity_review_decisions enable row level security;
revoke all on engineering_access.activity_review_decisions from public, anon, authenticated;

create function public.kpi_activity_review_feedback(p_year integer,p_month integer,p_employee integer)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare actor jsonb:=public.kpi_access();
begin
  if not engineering_access.has_report_permission(actor,'own_entry') or p_employee is null
    or (actor->>'role' is distinct from 'admin' and p_employee is distinct from (actor->>'employee_id')::integer) then
    raise exception 'دسترسی به نتیجهٔ بررسی این گزارش مجاز نیست.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_object_agg(l.id,jsonb_build_object('decision',d.decision,'reason',d.reason,
      'revised',l.updated_at is distinct from d.reviewed_updated_at))
    from public.activity_logs l join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
    where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month)
  ),'{}'::jsonb);
end;
$$;

create function public.kpi_decide_activity_review(p_year integer,p_month integer,p_employee integer,
  p_requested_at timestamptz,p_id bigint,p_decision text,p_reason text default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  report public.monthly_submissions;
  activity public.activity_logs;
  reason text:=nullif(btrim(p_reason),'');
  remaining bigint;
  rejected bigint;
begin
  if not engineering_access.can_review_monthly_report(actor,p_employee) then
    raise exception 'دسترسی به بررسی این گزارش مجاز نیست.' using errcode='42501';
  end if;
  if p_decision is null or p_decision not in ('approved','rejected')
    or (p_decision='rejected' and (reason is null or length(reason)>1000)) then
    raise exception 'تصمیم معتبر و در صورت رد، دلیل حداکثر ۱۰۰۰ کاراکتری وارد کنید.' using errcode='22023';
  end if;

  select s.* into report from public.monthly_submissions s
  where (s.employee_id,s.period_year,s.period_month)=(p_employee,p_year,p_month) for update;
  if not found or report.status<>'pending_review' or report.review_requested_at is distinct from p_requested_at then
    raise exception 'گزارش تغییر کرده یا دیگر در انتظار بررسی نیست. فهرست را به‌روزرسانی کنید.' using errcode='22023';
  end if;
  select l.* into activity from public.activity_logs l
  where l.id=p_id and (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month);
  if not found then raise exception 'ردیف به این گزارش تعلق ندارد.' using errcode='22023'; end if;

  insert into engineering_access.activity_review_decisions(activity_log_id,decision,reason,reviewed_updated_at,reviewed_by)
  values(activity.id,p_decision,case when p_decision='rejected' then reason end,activity.updated_at,auth.uid())
  on conflict(activity_log_id) do nothing;
  if not found then raise exception 'این ردیف قبلاً بررسی شده است. فهرست را به‌روزرسانی کنید.' using errcode='22023'; end if;

  select count(*) filter(where d.activity_log_id is null),count(*) filter(where d.decision='rejected')
  into remaining,rejected
  from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
  where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month);

  if remaining=0 then
    if rejected>0 then
      update public.monthly_submissions
      set status='draft',review_requested_at=null,submitted_at=null,approved_by=null,
        rejection_reason='ردیف‌های ردشده را اصلاح کنید یا در صورت ثبت اشتباه حذف کنید، سپس گزارش را دوباره بفرستید.'
      where id=report.id;
      return jsonb_build_object('status','draft');
    end if;
    update public.monthly_submissions
    set status='submitted',submitted_at=now(),approved_by=auth.uid(),rejection_reason=null
    where id=report.id;
    return jsonb_build_object('status','submitted');
  end if;
  return jsonb_build_object('status','pending_review','remaining',remaining);
end;
$$;

revoke all on function public.kpi_activity_review_feedback(integer,integer,integer),
  public.kpi_decide_activity_review(integer,integer,integer,timestamptz,bigint,text,text) from public,anon,authenticated;
grant execute on function public.kpi_activity_review_feedback(integer,integer,integer),
  public.kpi_decide_activity_review(integer,integer,integer,timestamptz,bigint,text,text) to authenticated;

-- Disable whole-report decisions from clients using the previous interface.
revoke execute on function public.kpi_approve_monthly_report(integer,integer,integer,timestamptz),
  public.kpi_reject_monthly_report(integer,integer,integer,timestamptz,text) from public, anon, authenticated;

CREATE OR REPLACE FUNCTION public.kpi_head_report_queue(p_year integer, p_month integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb := public.kpi_access();
begin
  if not engineering_access.has_report_permission(actor,'review') then
    raise exception 'دسترسی به فهرست بررسی مجاز نیست.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'employee_id', p.id, 'name', p.name_en, 'employee_no', p.employee_no,
      'requested_at', s.review_requested_at, 'department', d.name_fa,
      'activities', coalesce((
        select jsonb_agg(jsonb_build_object(
          'id',l.id,'decision',decision.decision,'review_reason',decision.reason,
          'activity', concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')),
          'source', l.source, 'hours', l.hours, 'count', l.doc_count, 'notes', l.notes,
          'project', project.name_fa, 'stakeholder', stakeholder.name_fa,
          'letter_number',l.letter_number,'no_letter_number',l.no_letter_number,'letter_date', l.letter_date, 'quality_reason', l.quality_reason
        ) order by l.id)
        from public.activity_logs l join public.activities a on a.id = l.activity_id
        left join engineering_access.activity_review_decisions decision on decision.activity_log_id=l.id
        left join public.projects project on project.id = l.project_id
        left join public.stakeholders stakeholder on stakeholder.id = l.stakeholder_id
        where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      ),'[]'::jsonb)
    ) order by p.name_en,p.id)
    from public.monthly_submissions s join public.personnel p on p.id = s.employee_id
    join public.departments d on d.id=p.department_id
    where s.period_year = p_year and s.period_month = p_month and s.status = 'pending_review'
      and engineering_access.can_review_monthly_report(actor,p.id)
  ),'[]'::jsonb);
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
update public.monthly_submissions set status='pending_review',submitted_at=null,approved_by=null,review_requested_at=clock_timestamp(),rejection_reason=null where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','pending_review'); end if;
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

CREATE OR REPLACE FUNCTION engineering_access.enforce_report_deadline()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  cutoff timestamptz;
  actor jsonb := public.kpi_access();
begin
  if tg_op = 'UPDATE' and old.status = new.status then return new; end if;
  if new.status = 'submitted' and auth.uid() is not null then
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
  if new.status = 'pending_review' then
    perform pg_advisory_xact_lock(192780, new.period_year*100+new.period_month);
    select deadline_at into cutoff from engineering_access.report_deadlines
      where period_year=new.period_year and period_month=new.period_month;
    if actor->>'role' is distinct from 'admin' and cutoff is not null and clock_timestamp() >= cutoff
      and not (tg_op='UPDATE' and old.status='draft' and old.rejection_reason is not null) and not exists (
      select 1 from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(new.employee_id,new.period_year,new.period_month)
    ) then
      raise exception 'مهلت ارسال گزارش برای بررسی به پایان رسیده است.' using errcode='22023';
    end if;
    delete from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(new.employee_id,new.period_year,new.period_month);
  end if;
  return new;
end;
$function$;

create function engineering_access.protect_approved_activity()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if exists(select 1 from engineering_access.activity_review_decisions
    where activity_log_id=old.id and decision='approved') then
    raise exception 'این ردیف قبلاً تأیید شده و قفل است. برای بازگشایی با ادمین تماس بگیرید.' using errcode='42501';
  end if;
  return case when tg_op='DELETE' then old else new end;
end;
$$;

revoke all on function engineering_access.protect_approved_activity() from public,anon,authenticated;
create trigger kpi_approved_activity_lock before update or delete on public.activity_logs
for each row execute function engineering_access.protect_approved_activity();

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
  report_state text;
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
  select status into report_state from public.monthly_submissions
  where (employee_id,period_year,period_month)=(p_employee,p_year,p_month) for update;
  if report_state in ('submitted','pending_review') then
    raise exception 'گزارش قفل است.' using errcode='42501';
  end if;
  perform pg_advisory_xact_lock(p_employee,p_year*100+p_month);
  if exists(select 1 from engineering_access.activity_review_decisions
    where activity_log_id=p_id and decision='approved') then
    raise exception 'این ردیف قبلاً تأیید شده و قفل است.' using errcode='42501';
  end if;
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
