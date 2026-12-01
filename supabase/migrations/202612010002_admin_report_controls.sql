create table engineering_access.report_deadline_overrides (
  employee_id integer not null references public.personnel(id),
  period_year integer not null check (period_year between 1300 and 1500),
  period_month integer not null check (period_month between 1 and 12),
  opened_by uuid not null,
  opened_at timestamptz not null default clock_timestamp(),
  primary key (employee_id,period_year,period_month)
);
alter table engineering_access.report_deadline_overrides enable row level security;
revoke all on engineering_access.report_deadline_overrides from public, anon, authenticated;

create function engineering_access.can_review_monthly_report(p_actor jsonb, p_employee integer)
returns boolean language sql stable set search_path = '' as $$
  select exists (
    select 1 from public.personnel p where p.id=p_employee and p.active
      and (p_actor->>'role'='admin' or (
        p_actor->>'role'='head' and p.department_id=(p_actor->>'department_id')::integer
        and p.id is distinct from (p_actor->>'employee_id')::integer))
  );
$$;
revoke all on function engineering_access.can_review_monthly_report(jsonb,integer) from public, anon, authenticated;

create function public.kpi_report_deadline_override(p_year integer,p_month integer,p_employee integer,p_open boolean)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'بازکردن مهلت فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12
    or not exists (select 1 from public.personnel where id=p_employee and active) then
    raise exception 'کارشناس یا دوره نامعتبر است.' using errcode='22023';
  end if;
  if p_open is not null then
    perform pg_advisory_xact_lock(192780,p_year*100+p_month);
    if p_open then
      insert into engineering_access.report_deadline_overrides(employee_id,period_year,period_month,opened_by)
      values(p_employee,p_year,p_month,auth.uid())
      on conflict (employee_id,period_year,period_month) do nothing;
    else
      delete from engineering_access.report_deadline_overrides
      where (employee_id,period_year,period_month)=(p_employee,p_year,p_month);
    end if;
  end if;
  return exists(select 1 from engineering_access.report_deadline_overrides
    where (employee_id,period_year,period_month)=(p_employee,p_year,p_month));
end;
$$;
revoke all on function public.kpi_report_deadline_override(integer,integer,integer,boolean) from public, anon;
grant execute on function public.kpi_report_deadline_override(integer,integer,integer,boolean) to authenticated;

CREATE OR REPLACE FUNCTION public.kpi_head_report_queue(p_year integer, p_month integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb := public.kpi_access();
begin
  if coalesce(actor->>'role','') not in ('head','admin') then
    raise exception 'دسترسی به فهرست بررسی مجاز نیست.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'employee_id', p.id, 'name', p.name_en, 'employee_no', p.employee_no,
      'requested_at', s.review_requested_at, 'department', d.name_fa,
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
    join public.departments d on d.id=p.department_id
    where s.period_year = p_year and s.period_month = p_month and s.status = 'pending_review'
      and p.active and (actor->>'role'='admin' or (
        p.department_id=(actor->>'department_id')::integer
        and p.id is distinct from (actor->>'employee_id')::integer))
  ),'[]'::jsonb);
end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_approve_monthly_report(p_year integer, p_month integer, p_employee integer, p_requested_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb := public.kpi_access();
begin
  if not engineering_access.can_review_monthly_report(actor,p_employee) then
    raise exception 'دسترسی به تأیید این گزارش مجاز نیست.' using errcode='42501';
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
$function$;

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
      or not engineering_access.can_review_monthly_report(actor,new.employee_id) then
      raise exception 'ثبت نهایی به تأیید رئیس همان واحد یا ادمین نیاز دارد.' using errcode='42501';
    end if;
  end if;
  if new.status = 'pending_review' then
    perform pg_advisory_xact_lock(192780, new.period_year*100+new.period_month);
    select deadline_at into cutoff from engineering_access.report_deadlines
      where period_year=new.period_year and period_month=new.period_month;
    if actor->>'role'='expert' and cutoff is not null and clock_timestamp() >= cutoff and not exists (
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

CREATE OR REPLACE FUNCTION public.kpi_report_deadline(p_year integer, p_month integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  cutoff timestamptz;
  actor jsonb := public.kpi_access();
begin
  if coalesce(actor->>'role','') not in ('admin','expert') then
    raise exception 'دسترسی به مهلت گزارش مجاز نیست.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;
  select deadline_at into cutoff
    from engineering_access.report_deadlines where period_year=p_year and period_month=p_month;
  return jsonb_build_object('deadline_at',cutoff,'server_now',clock_timestamp(),
    'override_open',exists(select 1 from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=((actor->>'employee_id')::integer,p_year,p_month)),
    'tehran_local',to_char(cutoff at time zone 'Asia/Tehran','YYYY-MM-DD"T"HH24:MI'));
end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_activity_score_list(p_department_id integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare my_dept integer:=p_department_id; result jsonb;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'تنظیم Effort واحدها فقط برای ادمین مجاز است.' using errcode='42501'; end if;
  if not exists(select 1 from public.departments where id=my_dept and active) then raise exception 'واحد فعال پیدا نشد.' using errcode='22023'; end if;
  select coalesce(jsonb_agg(jsonb_build_object('activity_id',a.id,'general_fa',a.general_fa,'specific_title',a.specific_title,'effort_score',coalesce(e.effort_score,a.effort_score),'value_score',a.value_score,'department_id',my_dept,'department',d.name_fa) order by a.general_fa,a.specific_title,a.id),'[]'::jsonb)
  into result from public.activities a left join engineering_access.department_activity_effort e on e.activity_id=a.id and e.department_id=my_dept left join public.departments d on d.id=my_dept where a.active;
  return result;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_set_activity_effort(p_activity_id integer, p_effort_score integer, p_department_id integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer:=p_department_id;
begin
  if r<>'admin' then raise exception 'تنظیم Effort واحدها فقط برای ادمین مجاز است.' using errcode='42501'; end if;
  if p_effort_score is null or p_effort_score not between 1 and 10 then raise exception 'Effort باید عدد صحیح بین ۱ تا ۱۰ باشد.' using errcode='22023'; end if;
  if not exists(select 1 from public.departments where id=my_dept and active) then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
  if not exists(select 1 from public.activities where id=p_activity_id and active) then raise exception 'نوع فعالیت فعال پیدا نشد.' using errcode='22023'; end if;
  insert into engineering_access.department_activity_effort(department_id,activity_id,effort_score,updated_by,updated_at) values(my_dept,p_activity_id,p_effort_score,auth.uid(),now()) on conflict(department_id,activity_id) do update set effort_score=excluded.effort_score,updated_by=excluded.updated_by,updated_at=excluded.updated_at;
  return jsonb_build_object('department_id',my_dept,'activity_id',p_activity_id,'effort_score',p_effort_score);
end $function$;

revoke all on function public.kpi_activity_score_list(integer) from public, anon;
revoke all on function public.kpi_set_activity_effort(integer,integer,integer) from public, anon;
grant execute on function public.kpi_activity_score_list(integer) to authenticated;
grant execute on function public.kpi_set_activity_effort(integer,integer,integer) to authenticated;
