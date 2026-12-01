-- Keep existing finalized reports and exclude pending reviews from official KPI data.
alter table public.monthly_submissions
  add column if not exists approved_by uuid,
  add column if not exists review_requested_at timestamptz,
  drop constraint monthly_submissions_status_check,
  add constraint monthly_submissions_status_check
    check (status in ('draft', 'missing', 'pending_review', 'submitted'));

CREATE OR REPLACE FUNCTION public.kpi_report_action(p_action text, p_year integer, p_month integer, p_employee integer DEFAULT NULL::integer, p_id bigint DEFAULT NULL::bigint, p_entry jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb:=public.kpi_access(); r text:=access->>'role'; eid integer; st text; entry public.activity_logs; rid bigint;
begin
if coalesce(r,'') not in ('admin','expert') then raise exception 'دسترسی به فرم مجاز نیست.' using errcode='42501'; end if;
eid:=case when r='admin' then p_employee else (access->>'employee_id')::integer end;
if eid is null or (p_employee is not null and p_employee<>eid) or (p_action='reopen' and r<>'admin') then raise exception 'این عملیات مجاز نیست.' using errcode='42501'; end if;
if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 or p_action is null or p_action not in ('save','delete','submit','reopen') then raise exception 'دوره یا عملیات نامعتبر است.' using errcode='22023'; end if;
insert into public.monthly_submissions(employee_id,period_year,period_month,status) values (eid,p_year,p_month,'draft') on conflict(employee_id,period_year,period_month) do nothing;
select s.status into st from public.monthly_submissions s where s.employee_id=eid and s.period_year=p_year and s.period_month=p_month for update;
if p_action='reopen' then
if st not in ('submitted','pending_review') then raise exception 'فقط گزارش ارسال‌شده قابل بازگشایی است.' using errcode='22023'; end if;
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','draft'); end if;
if st in ('submitted','pending_review') then raise exception 'گزارش قفل است. برای بازگشایی با ادمین تماس بگیرید.' using errcode='42501'; end if;
if p_action='submit' then
if not exists(select 1 from public.activity_logs where employee_id=eid and period_year=p_year and period_month=p_month) then raise exception 'ابتدا حداقل یک فعالیت ثبت کنید.' using errcode='22023'; end if;
update public.monthly_submissions set status='pending_review',submitted_at=null,approved_by=null,review_requested_at=clock_timestamp() where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','pending_review'); end if;
if p_action='delete' then
 delete from public.activity_logs where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
else
 entry:=jsonb_populate_record(null::public.activity_logs,p_entry);
 if entry.activity_id is null or entry.source is null or entry.hours is null or entry.doc_count is null or (entry.hours=0 and entry.doc_count=0) or length(entry.notes)>4000 then raise exception 'اطلاعات فعالیت را بررسی کنید.' using errcode='22023'; end if;
 if p_id is null then
 insert into public.activity_logs(period_year,period_month,employee_id,source,activity_id,stakeholder_id,project_id,hours,doc_count,letter_date,notes,quality_reason) values (p_year,p_month,eid,entry.source,entry.activity_id,entry.stakeholder_id,entry.project_id,entry.hours,entry.doc_count,entry.letter_date,entry.notes,entry.quality_reason) returning id into rid;
 else
 update public.activity_logs set source=entry.source,activity_id=entry.activity_id,stakeholder_id=entry.stakeholder_id,project_id=entry.project_id,hours=entry.hours,doc_count=entry.doc_count,letter_date=entry.letter_date,notes=entry.notes,quality_reason=entry.quality_reason,updated_at=now() where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
 end if;
end if;
if rid is null then raise exception 'این ردیف در گزارش انتخاب‌شده یافت نشد.' using errcode='42501'; end if;
update public.monthly_submissions set status='draft',submitted_at=null where employee_id=eid and period_year=p_year and period_month=p_month;
return jsonb_build_object('status','draft','id',rid);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_dashboard()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; depts integer[]; result jsonb;
begin
if r not in ('admin','management','head') then raise exception 'دسترسی به داشبورد مجاز نیست.' using errcode='42501'; end if;
if r='head' then
  select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
  if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
  select coalesce(array_agg(d.id order by d.id),array[my_dept]) into depts from public.departments d where d.discipline_code=(select discipline_code from public.departments where id=my_dept) and d.active;
  depts:=depts||my_dept;
end if;
with buckets as (
  select l.period_year,l.period_month,l.employee_id,l.source,l.activity_id,l.stakeholder_id,sum(l.hours) hours,sum(l.doc_count) doc_count,count(*) event_count
  from public.activity_logs l left join public.monthly_submissions s using(employee_id,period_year,period_month)
  join public.personnel lp on lp.id=l.employee_id
  where coalesce(s.status,'missing') not in ('draft','pending_review') and (r<>'head' or lp.department_id=any(depts)) group by 1,2,3,4,5,6)
select jsonb_build_object(
'logs',coalesce((select jsonb_agg(jsonb_build_object('period_year',b.period_year,'period_month',b.period_month,'hours',b.hours,'doc_count',b.doc_count,'event_count',b.event_count,'source',b.source,'activity_id',b.activity_id,'employee',jsonb_build_object('id',p.id,'department',jsonb_build_object('id',d.id,'name_fa',d.name_fa)), 'activity',jsonb_build_object('id',a.id,'general_fa',a.general_fa,'specific_title',a.specific_title,'effort_score',coalesce((select e.effort_score from engineering_access.department_activity_effort e where e.department_id=p.department_id and e.activity_id=b.activity_id),a.effort_score),'value_score',a.value_score),'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by b.period_year,b.period_month) from buckets b join public.personnel p on p.id=b.employee_id join public.departments d on d.id=p.department_id join public.activities a on a.id=b.activity_id left join public.stakeholders t on t.id=b.stakeholder_id),'[]'::jsonb),
'personnel',coalesce((select jsonb_agg(jsonb_build_object('id',p.id,'name_en',p.name_en,'active',p.active,'department',jsonb_build_object('name_fa',d.name_fa)) order by p.id) from public.personnel p join public.departments d on d.id=p.department_id where r<>'head' or p.department_id=any(depts)),'[]'::jsonb),
'submissions',coalesce((select jsonb_agg(jsonb_build_object('employee_id',s.employee_id,'period_year',s.period_year,'period_month',s.period_month,'status',s.status) order by s.employee_id) from public.monthly_submissions s join public.personnel sp on sp.id=s.employee_id where s.status='submitted' and (r<>'head' or sp.department_id=any(depts))),'[]'::jsonb),
'scope',case when r='head' then jsonb_build_object('departments',(select jsonb_agg(d.name_fa order by d.name_fa) from public.departments d where d.id=any(depts))) else null end,
'role',r) into result;
return result;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_project_load(p_demo boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; depts integer[]; outp jsonb;
begin
 if r not in ('admin','management','head') then raise exception 'مشاهدهٔ بار پروژه‌ها مجاز نیست.' using errcode='42501'; end if;
 if r='head' then
   select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
   if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
   select coalesce(array_agg(d.id order by d.id),array[my_dept]) into depts from public.departments d where d.discipline_code=(select discipline_code from public.departments where id=my_dept) and d.active;
   depts:=depts||my_dept;
 end if;
 with lines as (
   select l.period_year,l.period_month,l.employee_id,l.project_id,l.stakeholder_id,l.hours
   from public.activity_logs l
   left join public.monthly_submissions s using(employee_id,period_year,period_month)
   join public.personnel lp on lp.id=l.employee_id
   where (not coalesce(p_demo,false) or (l.period_year=1405 and l.period_month=6))
     and (r<>'head' or lp.department_id=any(depts))
     and ((r='admin' and not coalesce(p_demo,false)) or coalesce(s.status,'missing') not in ('draft','pending_review'))
   union all
   select period_year,period_month,employee_id,project_id,stakeholder_id,hours from engineering_access.demo_activity where p_demo is true
 ),totals as (select period_year,period_month,employee_id,project_id,stakeholder_id,sum(hours) hours from lines group by 1,2,3,4,5)
 select coalesce(jsonb_agg(jsonb_build_object('period_year',t.period_year,'period_month',t.period_month,'employee_id',t.employee_id,'department',d.name_fa,'project_id',t.project_id,'project',rj.name_fa,'project_code',rj.contract_no,'stakeholder_id',t.stakeholder_id,'stakeholder',s.name_fa,'hours',t.hours) order by t.period_year,t.period_month,t.employee_id,t.project_id,t.stakeholder_id),'[]'::jsonb) into outp
 from totals t join public.personnel p on p.id=t.employee_id join public.departments d on d.id=p.department_id left join public.projects rj on rj.id=t.project_id left join public.stakeholders s on s.id=t.stakeholder_id;
 return outp;
end $function$;


create or replace function engineering_access.enforce_report_deadline()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  cutoff timestamptz;
  actor jsonb := public.kpi_access();
begin
  if tg_op = 'UPDATE' and old.status = new.status then return new; end if;
  if new.status = 'submitted' and auth.uid() is not null then
    if tg_op <> 'UPDATE' or old.status <> 'pending_review'
      or (actor->>'role') is distinct from 'head'
      or new.approved_by is distinct from auth.uid()
      or not exists (
        select 1 from public.personnel p where p.id = new.employee_id and p.active
          and p.department_id = (actor->>'department_id')::integer
          and p.id is distinct from (actor->>'employee_id')::integer
      ) then
      raise exception 'ثبت نهایی فقط با تأیید رئیس همان واحد انجام می‌شود.' using errcode='42501';
    end if;
  end if;
  if new.status = 'pending_review' and actor->>'role' = 'expert' then
    perform pg_advisory_xact_lock(192780, new.period_year*100+new.period_month);
    select deadline_at into cutoff from engineering_access.report_deadlines
      where period_year=new.period_year and period_month=new.period_month;
    if cutoff is not null and clock_timestamp() >= cutoff then
      raise exception 'مهلت ارسال گزارش برای بررسی به پایان رسیده است.' using errcode='22023';
    end if;
  end if;
  return new;
end;
$$;

create or replace function public.kpi_head_report_queue(p_year integer, p_month integer)
returns jsonb
language plpgsql
stable security definer
set search_path = ''
as $$
declare actor jsonb := public.kpi_access();
begin
  if (actor->>'role') is distinct from 'head' then
    raise exception 'فهرست بررسی فقط برای رئیس واحد در دسترس است.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'employee_id', p.id, 'name', p.name_en, 'employee_no', p.employee_no,
      'requested_at', s.review_requested_at,
      'activities', coalesce((
        select jsonb_agg(jsonb_build_object(
          'activity', concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')),
          'source', l.source, 'hours', l.hours, 'count', l.doc_count, 'notes', l.notes,
          'project', project.name_fa, 'stakeholder', stakeholder.name_fa,
          'letter_date', l.letter_date, 'quality_reason', l.quality_reason
        ) order by l.id)
        from public.activity_logs l join public.activities a on a.id = l.activity_id
        left join public.projects project on project.id = l.project_id
        left join public.stakeholders stakeholder on stakeholder.id = l.stakeholder_id
        where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      ),'[]'::jsonb)
    ) order by p.name_en,p.id)
    from public.monthly_submissions s join public.personnel p on p.id = s.employee_id
    where s.period_year = p_year and s.period_month = p_month and s.status = 'pending_review'
      and p.active and p.department_id = (actor->>'department_id')::integer
      and p.id is distinct from (actor->>'employee_id')::integer
  ),'[]'::jsonb);
end;
$$;

create or replace function public.kpi_approve_monthly_report(p_year integer, p_month integer, p_employee integer, p_requested_at timestamptz)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare actor jsonb := public.kpi_access();
begin
  if (actor->>'role') is distinct from 'head' or not exists (
    select 1 from public.personnel p where p.id=p_employee and p.active
      and p.department_id=(actor->>'department_id')::integer
      and p.id is distinct from (actor->>'employee_id')::integer
  ) then
    raise exception 'تأیید فقط برای گزارش کارشناسان واحد خودتان مجاز است.' using errcode='42501';
  end if;
  update public.monthly_submissions s set status='submitted',submitted_at=now(),approved_by=auth.uid()
    where (s.employee_id,s.period_year,s.period_month)=(p_employee,p_year,p_month)
      and s.status='pending_review' and s.review_requested_at=p_requested_at and exists (
        select 1 from public.activity_logs l
        where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      );
  if not found then
    raise exception 'گزارش تغییر کرده یا در انتظار تأیید نیست. فهرست را به‌روزرسانی کنید.' using errcode='22023';
  end if;
  return jsonb_build_object('status','submitted');
end;
$$;

-- Report writes go through the existing locking RPC. Administrative reads stay available.
revoke insert, update, delete on public.monthly_submissions, public.activity_logs from authenticated;
revoke all on function public.kpi_head_report_queue(integer,integer) from public, anon;
revoke all on function public.kpi_approve_monthly_report(integer,integer,integer,timestamptz) from public, anon;
grant execute on function public.kpi_head_report_queue(integer,integer) to authenticated;
grant execute on function public.kpi_approve_monthly_report(integer,integer,integer,timestamptz) to authenticated;
