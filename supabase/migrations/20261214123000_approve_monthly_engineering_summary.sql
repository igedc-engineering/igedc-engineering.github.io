begin;

create table engineering_access.monthly_summary_approvals (
  period_year integer not null,
  period_month integer not null,
  revision text not null,
  approved_at timestamptz not null default now(),
  approved_by uuid not null,
  primary key (period_year, period_month, revision)
);

alter table engineering_access.monthly_summary_approvals enable row level security;
revoke all on engineering_access.monthly_summary_approvals from public, anon, authenticated;

-- Identify the exact submitted reports and activity rows included in the monthly summary.
create function engineering_access.monthly_summary_revision(p_year integer, p_month integer)
returns text language sql stable set search_path = '' as $$
  with submitted as (
    select s.* from public.monthly_submissions s
    where (s.period_year, s.period_month, s.status) = (p_year, p_month, 'submitted')
  ), entries as (
    select l.*, p.department_id as report_department,
      coalesce(e.effort_score, a.effort_score, 0) as report_effort,
      coalesce(a.value_score, 0) as report_value
    from public.activity_logs l
    join submitted s using (employee_id, period_year, period_month)
    join public.personnel p on p.id = l.employee_id
    left join public.activities a on a.id = l.activity_id
    left join engineering_access.department_activity_effort e
      on (e.department_id, e.activity_id) = (p.department_id, l.activity_id)
  )
  select case when exists (select 1 from submitted) then md5(jsonb_build_array(
    (select jsonb_agg(to_jsonb(s) order by s.employee_id) from submitted s),
    (select jsonb_agg(to_jsonb(l) order by l.id) from entries l)
  )::text) end;
$$;

create function engineering_access.monthly_summary_is_approved(p_year integer, p_month integer)
returns boolean language sql stable set search_path = '' as $$
  select exists (
    select 1 from engineering_access.monthly_summary_approvals a
    where (a.period_year, a.period_month) = (p_year, p_month)
      and a.revision = engineering_access.monthly_summary_revision(p_year, p_month)
  );
$$;

revoke all on function engineering_access.monthly_summary_revision(integer, integer),
  engineering_access.monthly_summary_is_approved(integer, integer) from public, anon, authenticated;

create function public.kpi_approve_monthly_summary(p_year integer, p_month integer, p_revision text)
returns void language plpgsql security definer set search_path = '' as $$
declare
  actor jsonb := public.kpi_access();
  current_revision text;
begin
  if (actor->>'role') is distinct from 'engineering_viewer'
    or not coalesce(actor->'permissions' ? 'organization', false) then
    raise exception 'تأیید گزارش ماهانه فقط برای معاون مدیر در امور مهندسی مجاز است.' using errcode = '42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode = '22023';
  end if;

  current_revision := engineering_access.monthly_summary_revision(p_year, p_month);
  if current_revision is null or current_revision is distinct from p_revision then
    raise exception 'نسخهٔ گزارش تغییر کرده یا گزارشی برای تأیید موجود نیست. صفحه را به‌روز کنید.' using errcode = '22023';
  end if;

  insert into engineering_access.monthly_summary_approvals (period_year, period_month, revision, approved_by)
    values (p_year, p_month, current_revision, auth.uid())
    on conflict do nothing;
end;
$$;

revoke all on function public.kpi_approve_monthly_summary(integer, integer, text) from public, anon, authenticated;
grant execute on function public.kpi_approve_monthly_summary(integer, integer, text) to authenticated;

alter function public.kpi_scoped_report(integer, integer, integer, integer) set schema engineering_access;
revoke all on function engineering_access.kpi_scoped_report(integer, integer, integer, integer)
  from public, anon, authenticated;

create function public.kpi_scoped_report(p_year integer default null, p_month integer default null,
  p_department integer default null, p_employee integer default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  actor jsonb := public.kpi_access();
  actor_role text := actor->>'role';
  report jsonb;
  revision text;
  approved boolean;
begin
  if actor_role in ('management', 'executive_viewer') then
    if not coalesce(actor->'permissions' ?| array['organization','units','people','projects','stakeholders','activities','sources'], false) then
      raise exception 'مشاهدهٔ گزارش برای این سطح مجاز نیست.' using errcode = '42501';
    end if;
    if (p_department is not null and not coalesce(actor->'permissions' ? 'units', false))
      or (p_employee is not null and not coalesce(actor->'permissions' ? 'people', false)) then
      raise exception 'این فیلتر برای سطح دسترسی شما فعال نیست.' using errcode = '42501';
    end if;
    if p_year is null and p_month is null then
      return coalesce((
        select jsonb_agg(jsonb_build_object('year', a.period_year, 'month', a.period_month)
          order by a.period_year desc, a.period_month desc)
        from (select distinct period_year, period_month from engineering_access.monthly_summary_approvals) a
        where engineering_access.monthly_summary_is_approved(a.period_year, a.period_month)
      ), '[]'::jsonb);
    end if;
    if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
      raise exception 'دورهٔ گزارش نامعتبر است.' using errcode = '22023';
    end if;
    if not engineering_access.monthly_summary_is_approved(p_year, p_month) then
      return jsonb_build_object('awaiting_monthly_approval', true);
    end if;
  end if;

  report := engineering_access.kpi_scoped_report(p_year, p_month, p_department, p_employee);
  if actor_role = 'management' and report ? 'management_summary' then
    -- The published view includes approved months only, including its historical trend.
    report := jsonb_set(report, '{management_summary}',
      ((report->'management_summary') - 'pending_reports' - 'pending_hours') || jsonb_build_object('trend', (
        select coalesce(jsonb_agg(
          case when engineering_access.monthly_summary_is_approved((row->>'year')::integer, (row->>'month')::integer)
            then row else jsonb_set(row, '{hours}', 'null'::jsonb) end order by idx
        ), '[]'::jsonb)
        from jsonb_array_elements(report #> '{management_summary,trend}') with ordinality as trend(row, idx)
      )));
  elsif actor_role = 'engineering_viewer' and p_year is not null and p_month is not null
    and p_department is null and p_employee is null and coalesce(actor->'permissions' ? 'organization', false) then
    revision := engineering_access.monthly_summary_revision(p_year, p_month);
    approved := engineering_access.monthly_summary_is_approved(p_year, p_month);
    report := report || jsonb_build_object('monthly_approval', jsonb_build_object(
      'approved', approved, 'revision', revision
    ));
  end if;
  return report;
end;
$$;

revoke all on function public.kpi_scoped_report(integer, integer, integer, integer) from public, anon, authenticated;
grant execute on function public.kpi_scoped_report(integer, integer, integer, integer) to authenticated;

commit;
