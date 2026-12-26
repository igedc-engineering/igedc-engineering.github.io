-- Row-level review queue and legacy approvals. No activity log data is rewritten.
CREATE TABLE engineering_access.activity_review_queue (
  activity_log_id bigint PRIMARY KEY REFERENCES public.activity_logs(id) ON DELETE CASCADE,
  state text NOT NULL CHECK (state IN ('pending','legacy_approved')),
  requested_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE engineering_access.activity_review_queue ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON engineering_access.activity_review_queue FROM PUBLIC, anon, authenticated;
-- Preserve older finalized reports, including head self-finalizations lacking row decisions.
INSERT INTO engineering_access.activity_review_queue(activity_log_id,state,requested_at)
SELECT l.id,'legacy_approved',coalesce(s.submitted_at,clock_timestamp())
FROM public.activity_logs l JOIN public.monthly_submissions s USING(employee_id,period_year,period_month)
LEFT JOIN engineering_access.activity_review_decisions d ON d.activity_log_id=l.id
WHERE s.status='submitted' AND d.decision IS DISTINCT FROM 'approved';
-- Preserve the pre-release queue for reports already sent.
INSERT INTO engineering_access.activity_review_queue(activity_log_id,state,requested_at)
SELECT l.id,'pending',coalesce(s.review_requested_at,clock_timestamp())
FROM public.activity_logs l JOIN public.monthly_submissions s USING(employee_id,period_year,period_month)
LEFT JOIN engineering_access.activity_review_decisions d ON d.activity_log_id=l.id
WHERE s.status='pending_review' AND d.activity_log_id IS NULL;


CREATE OR REPLACE FUNCTION engineering_access.protect_approved_activity()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
  if exists(select 1 from engineering_access.activity_review_decisions
    where activity_log_id=old.id and decision='approved') or exists(select 1 from engineering_access.activity_review_queue where activity_log_id=old.id and state='legacy_approved') then
    raise exception 'این ردیف قبلاً تأیید شده و قفل است. برای بازگشایی با ادمین تماس بگیرید.' using errcode='42501';
  end if;
  return case when tg_op='DELETE' then old else new end;
end;
$function$
;

CREATE OR REPLACE FUNCTION engineering_access.enforce_report_deadline()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  cutoff timestamptz;
  head_finalizing boolean := false;
  owner_finalizing boolean := false;
  actor jsonb := public.kpi_access();
begin
  if tg_op = 'UPDATE' and old.status = new.status then return new; end if;
  if tg_op='UPDATE' and new.status='submitted' and auth.uid() is not null then
    head_finalizing := coalesce(old.status in ('draft','missing')
      and new.approved_by=auth.uid() and new.review_requested_at is null
      and (((actor->>'role')='head' and (actor->>'employee_id')::integer=new.employee_id) or
      ((actor->>'role')='admin' and exists(select 1 from engineering_access.members m where m.employee_id=new.employee_id and m.role='head'))), false);
  end if;
  if tg_op='UPDATE' and new.status='submitted' and old.status='draft' and auth.uid() is not null then
    owner_finalizing:=coalesce((actor->>'role'='admin' or (actor->>'employee_id')::integer=new.employee_id)
      and engineering_access.has_report_permission(actor,'own_entry')
      and exists(select 1 from public.activity_logs l where (l.employee_id,l.period_year,l.period_month)=(new.employee_id,new.period_year,new.period_month))
      and not exists(select 1 from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
      left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
      where (l.employee_id,l.period_year,l.period_month)=(new.employee_id,new.period_year,new.period_month)
        and q.state is distinct from 'legacy_approved' and (d.decision is distinct from 'approved' or d.reviewed_updated_at is distinct from l.updated_at)),false);
  end if;
  if new.status = 'submitted' and auth.uid() is not null and not head_finalizing and not owner_finalizing then
    if tg_op <> 'UPDATE' or old.status <> 'pending_review'
      or new.approved_by is distinct from auth.uid()
      or not engineering_access.can_review_monthly_report(actor,new.employee_id)
      or not exists(select 1 from public.activity_logs l where
        (l.employee_id,l.period_year,l.period_month)=(new.employee_id,new.period_year,new.period_month))
      or exists(
        select 1 from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
        left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
        where (l.employee_id,l.period_year,l.period_month)=(new.employee_id,new.period_year,new.period_month)
          and q.state is distinct from 'legacy_approved' and (d.decision is distinct from 'approved' or d.reviewed_updated_at is distinct from l.updated_at)
      ) then
      raise exception 'ثبت نهایی به تأیید تک‌تک ردیف‌ها توسط رئیس واحد یا ادمین نیاز دارد.' using errcode='42501';
    end if;
  end if;
  if new.status = 'pending_review' or head_finalizing or owner_finalizing then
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
$function$
;

CREATE OR REPLACE FUNCTION public.kpi_report_action(p_action text, p_year integer, p_month integer, p_employee integer DEFAULT NULL::integer, p_id bigint DEFAULT NULL::bigint, p_entry jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb:=public.kpi_access(); r text:=access->>'role'; eid integer; st text; entry public.activity_logs; rid bigint;
queue_count bigint; locked_count bigint; affected bigint; rejection text;
begin
if not engineering_access.has_report_permission(access,'own_entry') then raise exception 'دسترسی به فرم مجاز نیست.' using errcode='42501'; end if;
eid:=case when r='admin' then p_employee else (access->>'employee_id')::integer end;
if eid is null or (p_employee is not null and p_employee<>eid) or (p_action='reopen' and r<>'admin') then raise exception 'این عملیات مجاز نیست.' using errcode='42501'; end if;
if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 or p_action is null or p_action not in ('save','delete','submit','reopen') then raise exception 'دوره یا عملیات نامعتبر است.' using errcode='22023'; end if;
if not exists(select 1 from public.personnel p where p.id=eid and p.active) then raise exception 'کارشناس معتبر نیست.' using errcode='42501'; end if;
insert into public.monthly_submissions(employee_id,period_year,period_month,status) values(eid,p_year,p_month,'draft') on conflict(employee_id,period_year,period_month) do nothing;
select s.status,s.rejection_reason into st,rejection from public.monthly_submissions s where (s.employee_id,s.period_year,s.period_month)=(eid,p_year,p_month) for update;
if p_action='reopen' then
  if st not in ('submitted','pending_review') and not exists(select 1 from public.activity_logs l
    left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
    left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
    where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and (d.decision='approved' or q.state='legacy_approved')) then
    raise exception 'گزارش ردیف قفل‌شده یا ارسال‌شده ندارد.' using errcode='22023';
  end if;
  delete from engineering_access.activity_review_queue q using public.activity_logs l where q.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month);
  delete from engineering_access.activity_review_decisions d using public.activity_logs l where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month);
  update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null,rejection_reason=null where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','draft');
end if;
perform engineering_access.assert_report_edit_deadline(access,eid,p_year,p_month);
if p_id is not null and not exists(select 1 from public.activity_logs l where l.id=p_id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month)) then
  raise exception 'این ردیف در گزارش انتخاب‌شده یافت نشد.' using errcode='42501';
end if;
if p_action='submit' then
  if exists(select 1 from engineering_access.hour_exception_requests h where (h.employee_id,h.period_year,h.period_month)=(eid,p_year,p_month) and h.state='pending') then
    raise exception 'پیش از ارسال، درخواست‌های استثنای نفرساعت این دوره باید تعیین تکلیف شوند.' using errcode='22023';
  end if;
  if exists(select 1 from engineering_access.activity_review_decisions d join public.activity_logs l on l.id=d.activity_log_id
    where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and (p_id is null or l.id=p_id) and d.decision='rejected' and l.updated_at is not distinct from d.reviewed_updated_at) then
    raise exception 'ردیف ردشده را ابتدا اصلاح کنید.' using errcode='22023';
  end if;
  if ((r='head' and (access->>'employee_id')::integer=eid) or (r='admin' and exists(select 1 from engineering_access.members m where m.employee_id=eid and m.role='head'))) then
    if p_id is not null then raise exception 'رئیس واحد باید گزارش خود را یکجا ثبت نهایی کند.' using errcode='22023'; end if;
    if st='submitted' or not exists(select 1 from public.activity_logs l where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month)) then raise exception 'فعالیتی برای ثبت نهایی وجود ندارد.' using errcode='22023'; end if;
    insert into engineering_access.activity_review_queue(activity_log_id,state)
      select l.id,'legacy_approved' from public.activity_logs l where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month)
      on conflict(activity_log_id) do update set state='legacy_approved';
    update public.monthly_submissions set status='submitted',submitted_at=clock_timestamp(),approved_by=auth.uid(),review_requested_at=null,rejection_reason=null where (employee_id,period_year,period_month)=(eid,p_year,p_month);
    return jsonb_build_object('status','submitted');
  end if;
  -- Only eligible, unsent rows are queued; preserve unrelated approved and pending rows.
  delete from engineering_access.activity_review_decisions d using public.activity_logs l
    where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month)
      and (p_id is null or l.id=p_id) and d.decision='rejected';
  insert into engineering_access.activity_review_queue(activity_log_id,state)
    select l.id,'pending' from public.activity_logs l
    left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
    where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and (p_id is null or l.id=p_id)
      and d.decision is distinct from 'approved'
    on conflict(activity_log_id) do nothing;
  get diagnostics affected=ROW_COUNT;
  if affected=0 then
    if p_id is null and st='draft' and exists(select 1 from public.activity_logs l where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month))
      and not exists(select 1 from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
        left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
        where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and q.state is distinct from 'legacy_approved'
          and (d.decision is distinct from 'approved' or d.reviewed_updated_at is distinct from l.updated_at)) then
      update public.monthly_submissions set status='submitted',submitted_at=clock_timestamp(),review_requested_at=null,rejection_reason=null,
        approved_by=(select d.reviewed_by from engineering_access.activity_review_decisions d join public.activity_logs l on l.id=d.activity_log_id
          where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and d.decision='approved' order by d.reviewed_at desc limit 1)
      where (employee_id,period_year,period_month)=(eid,p_year,p_month);
      return jsonb_build_object('status','submitted');
    end if;
    raise exception 'ردیف قابل ارسال جدیدی وجود ندارد.' using errcode='22023';
  end if;
  update public.monthly_submissions set status='pending_review',submitted_at=null,approved_by=null,
    review_requested_at=greatest(clock_timestamp(),review_requested_at+interval '1 microsecond'),rejection_reason=null
    where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','pending_review','sent',affected);
end if;
if p_action='delete' and p_id is null then raise exception 'ردیف انتخاب نشده است.' using errcode='22023'; end if;
if p_id is not null and (exists(select 1 from engineering_access.activity_review_decisions where activity_log_id=p_id and decision='approved')
    or exists(select 1 from engineering_access.activity_review_queue where activity_log_id=p_id and state='legacy_approved')) then
  raise exception 'این فعالیت تأیید شده و قابل ویرایش یا حذف نیست؛ برای بازگشایی با ادمین تماس بگیرید.' using errcode='42501';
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
 insert into public.activity_logs(period_year,period_month,employee_id,source,activity_id,stakeholder_id,project_id,hours,doc_count,letter_number,no_letter_number,letter_date,notes,quality_reason,document_type_code) values (p_year,p_month,eid,entry.source,entry.activity_id,entry.stakeholder_id,entry.project_id,entry.hours,entry.doc_count,entry.letter_number,entry.no_letter_number,entry.letter_date,entry.notes,entry.quality_reason,entry.document_type_code) returning id into rid;
 else
 update public.activity_logs set source=entry.source,activity_id=entry.activity_id,stakeholder_id=entry.stakeholder_id,project_id=entry.project_id,hours=entry.hours,doc_count=entry.doc_count,letter_number=entry.letter_number,no_letter_number=entry.no_letter_number,letter_date=entry.letter_date,notes=entry.notes,quality_reason=entry.quality_reason,document_type_code=case when p_entry ? 'document_type_code' then entry.document_type_code else document_type_code end,updated_at=clock_timestamp() where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
 end if;
end if;
if rid is null then raise exception 'این ردیف در گزارش انتخاب‌شده یافت نشد.' using errcode='42501'; end if;

select count(*) filter(where q.state='pending'),count(*) filter(where d.decision='approved' or q.state='legacy_approved')
into queue_count,locked_count
from public.activity_logs l left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month);
if queue_count>0 then
  update public.monthly_submissions set status='pending_review',review_requested_at=greatest(clock_timestamp(),review_requested_at+interval '1 microsecond')
    where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','pending_review','previous_status',st,'id',rid);
end if;
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null
where (employee_id,period_year,period_month)=(eid,p_year,p_month);
return jsonb_build_object('status','draft','previous_status',st,'id',rid);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_decide_activity_review(p_year integer, p_month integer, p_employee integer, p_requested_at timestamp with time zone, p_id bigint, p_decision text, p_reason text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  actor jsonb:=public.kpi_access();
  report public.monthly_submissions;
  reason text:=nullif(btrim(p_reason),'');
  remaining bigint;
  rejected bigint;
  unsent bigint;
  affected bigint;
begin
  if not engineering_access.can_review_monthly_report(actor,p_employee) then raise exception 'دسترسی به بررسی این گزارش مجاز نیست.' using errcode='42501'; end if;
  if p_decision is null or p_decision not in ('approved','rejected') or (p_decision='rejected' and (reason is null or length(reason)>1000)) then
    raise exception 'تصمیم معتبر و در صورت رد، دلیل حداکثر ۱۰۰۰ کاراکتری وارد کنید.' using errcode='22023';
  end if;
  select s.* into report from public.monthly_submissions s where (s.employee_id,s.period_year,s.period_month)=(p_employee,p_year,p_month) for update;
  if not found or report.status<>'pending_review' or report.review_requested_at is distinct from p_requested_at then raise exception 'گزارش تغییر کرده یا دیگر در انتظار بررسی نیست. فهرست را به‌روزرسانی کنید.' using errcode='22023'; end if;
  insert into engineering_access.activity_review_decisions(activity_log_id,decision,reason,reviewed_updated_at,reviewed_by)
    select l.id,p_decision,case when p_decision='rejected' then reason end,l.updated_at,auth.uid()
    from public.activity_logs l join engineering_access.activity_review_queue q on q.activity_log_id=l.id and q.state='pending'
    where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month) and (p_id is null or l.id=p_id)
    on conflict(activity_log_id) do nothing;
  get diagnostics affected=ROW_COUNT;
  if affected=0 then raise exception 'ردیف ارسال نشده یا قبلاً بررسی شده است.' using errcode='22023'; end if;
  delete from engineering_access.activity_review_queue q using public.activity_logs l,engineering_access.activity_review_decisions d
    where q.activity_log_id=l.id and d.activity_log_id=l.id and q.state='pending'
      and (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month) and (p_id is null or l.id=p_id);
  select count(*) filter(where q.state='pending'),count(*) filter(where d.decision='rejected'),
    count(*) filter(where q.state is distinct from 'legacy_approved' and d.decision is distinct from 'approved')
    into remaining,rejected,unsent
    from public.activity_logs l left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
    left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
    where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month);
  if remaining>0 then
    update public.monthly_submissions set review_requested_at=greatest(clock_timestamp(),review_requested_at+interval '1 microsecond') where id=report.id;
    return jsonb_build_object('status','pending_review','remaining',remaining,'reviewed',affected);
  end if;
  if unsent=0 then
    update public.monthly_submissions set status='submitted',submitted_at=clock_timestamp(),approved_by=auth.uid(),rejection_reason=null where id=report.id;
    return jsonb_build_object('status','submitted','reviewed',affected);
  end if;
  update public.monthly_submissions set status='draft',review_requested_at=null,submitted_at=null,approved_by=null,
    rejection_reason=case when rejected>0 then 'ردیف‌های ردشده را اصلاح کنید یا در صورت ثبت اشتباه حذف کنید، سپس دوباره بفرستید.' else null end where id=report.id;
  return jsonb_build_object('status','draft','remaining_unsent',unsent,'rejected',rejected,'reviewed',affected);
end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_activity_review_feedback(p_year integer, p_month integer, p_employee integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb:=public.kpi_access();
begin
  if not engineering_access.has_report_permission(actor,'own_entry') or p_employee is null
    or (actor->>'role' is distinct from 'admin' and p_employee is distinct from (actor->>'employee_id')::integer) then
    raise exception 'دسترسی به نتیجهٔ بررسی این گزارش مجاز نیست.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_object_agg(l.id,jsonb_build_object('decision',case when q.state='legacy_approved' then 'approved' when q.state='pending' then 'pending' else d.decision end,'reason',d.reason,
      'revised',d.decision='rejected' and l.updated_at is distinct from d.reviewed_updated_at))
    from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id left join engineering_access.activity_review_queue q on q.activity_log_id=l.id
    where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month) and (q.activity_log_id is not null or d.activity_log_id is not null)
  ),'{}'::jsonb);
end;
$function$
;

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
        join engineering_access.activity_review_queue q on q.activity_log_id=l.id and q.state='pending'
        left join engineering_access.activity_review_decisions decision on decision.activity_log_id=l.id
        left join public.projects project on project.id = l.project_id
        left join public.stakeholders stakeholder on stakeholder.id = l.stakeholder_id
        where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      ),'[]'::jsonb)
    ) order by p.name_en,p.id)
    from public.monthly_submissions s join public.personnel p on p.id = s.employee_id
    join public.departments d on d.id=p.department_id
    where s.period_year = p_year and s.period_month = p_month and s.status = 'pending_review'
      and engineering_access.can_review_monthly_report(actor,p.id) and exists(select 1 from public.activity_logs l join engineering_access.activity_review_queue q on q.activity_log_id=l.id and q.state='pending' where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month))
  ),'[]'::jsonb);
end;
$function$
;

CREATE OR REPLACE FUNCTION public.kpi_approve_monthly_report(p_year integer, p_month integer, p_employee integer, p_requested_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin return public.kpi_decide_activity_review(p_year,p_month,p_employee,p_requested_at,null,'approved',null); end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_reject_monthly_report(p_year integer, p_month integer, p_employee integer, p_requested_at timestamp with time zone, p_reason text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin return public.kpi_decide_activity_review(p_year,p_month,p_employee,p_requested_at,null,'rejected',p_reason); end;
$function$;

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
  if p_id is not null and (not exists(select 1 from public.activity_logs l where l.id=p_id and (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month))
    or exists(select 1 from engineering_access.activity_review_decisions d where d.activity_log_id=p_id and d.decision='approved')
    or exists(select 1 from engineering_access.activity_review_queue q where q.activity_log_id=p_id and q.state='legacy_approved')) then
      raise exception 'این فعالیت قفل شده یا به گزارش شما تعلق ندارد.' using errcode='42501';
  end if;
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
$function$
;

CREATE OR REPLACE FUNCTION public.kpi_expert_form()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb:=public.kpi_access(); eid integer; result jsonb;
begin
eid:=(actor->>'employee_id')::integer;
if eid is null or not engineering_access.has_report_permission(actor,'own_entry') then raise exception 'دسترسی به فرم کارشناس مجاز نیست.' using errcode='42501'; end if;
select jsonb_build_object(
'personnel',jsonb_build_array(jsonb_build_object('id',p.id,'employee_no',p.employee_no,'name_en',p.name_en,'active',p.active,'department',jsonb_build_object('name_fa',d.name_fa))),
'activities',coalesce((select jsonb_agg(jsonb_build_object('id',a.id,'general_fa',a.general_fa,'specific_title',a.specific_title,'avg_hours_doc',a.avg_hours_doc,'effort_score',coalesce(e.effort_score,a.effort_score),'value_score',a.value_score) order by a.general_fa,a.id) from public.activities a left join engineering_access.department_activity_effort e on e.activity_id=a.id and e.department_id=p.department_id where a.active),'[]'::jsonb),
'stakeholders',coalesce((select jsonb_agg(jsonb_build_object('id',t.id,'name_fa',t.name_fa) order by t.name_fa) from public.stakeholders t where t.active),'[]'::jsonb),
'projects',coalesce((select jsonb_agg(jsonb_build_object('id',r.id,'name_fa',r.name_fa,'stakeholder_id',r.stakeholder_id) order by r.name_fa) from public.projects r where r.active),'[]'::jsonb),
'logs',coalesce((select jsonb_agg(jsonb_build_object('id',l.id,'employee',jsonb_build_object('id',eid),'period_year',l.period_year,'period_month',l.period_month,'hours',l.hours,'doc_count',l.doc_count,'source',l.source,'activity_id',l.activity_id,'stakeholder_id',l.stakeholder_id,'project_id',l.project_id,'letter_number',l.letter_number,'no_letter_number',l.no_letter_number,'letter_date',l.letter_date,'notes',l.notes,'document_type_code',l.document_type_code,'document_project_type',l.document_project_type,'document_value',l.document_value,'document_effort',l.document_effort,'document_standard_hours',l.document_standard_hours,'document_matrix_version',l.document_matrix_version,'activity',jsonb_build_object('general_fa',a.general_fa,'specific_title',a.specific_title),'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by l.id) from public.activity_logs l join public.activities a on a.id=l.activity_id left join public.stakeholders t on t.id=l.stakeholder_id where l.employee_id=eid),'[]'::jsonb),
'submissions',coalesce((select jsonb_agg(jsonb_build_object('employee_id',s.employee_id,'period_year',s.period_year,'period_month',s.period_month,'status',s.status,'rejection_reason',s.rejection_reason)) from public.monthly_submissions s where s.employee_id=eid),'[]'::jsonb)) into result from public.personnel p join public.departments d on d.id=p.department_id where p.id=eid;
return result;
end $function$
;