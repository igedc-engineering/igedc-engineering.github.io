-- Export one reporting period without including Auth or role records.
create or replace function public.kpi_monthly_backup(p_year integer, p_month integer)
returns text
language plpgsql
stable security definer
set search_path to ''
as $$
declare
  snapshot jsonb;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'دانلود نسخهٔ پشتیبان فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;

  with logs as (
    select * from public.activity_logs l where l.period_year=p_year and l.period_month=p_month
  ), reports as (
    select * from public.monthly_submissions s where s.period_year=p_year and s.period_month=p_month
  ), staff as (
    select p.* from public.personnel p where p.id in (
      select employee_id from logs union select employee_id from reports
    )
  ), projects as (
    select p.* from public.projects p where p.id in (select project_id from logs)
  )
  select jsonb_build_object(
    'format', 'igedc-monthly-backup', 'version', 1, 'exported_at', statement_timestamp(),
    'period_year', p_year, 'period_month', p_month, 'calendar', 'solar-hijri',
    'report_deadline', (select to_jsonb(d) from engineering_access.report_deadlines d
      where d.period_year=p_year and d.period_month=p_month),
    'activity_logs', coalesce((select jsonb_agg(to_jsonb(l) order by l.id) from logs l), '[]'::jsonb),
    'monthly_submissions', coalesce((select jsonb_agg(to_jsonb(s) order by s.id) from reports s), '[]'::jsonb),
    'references', jsonb_build_object(
      'personnel', coalesce((select jsonb_agg(to_jsonb(p) order by p.id) from staff p), '[]'::jsonb),
      'departments', coalesce((select jsonb_agg(to_jsonb(d) order by d.id) from public.departments d
        where d.id in (select department_id from staff)), '[]'::jsonb),
      'activities', coalesce((select jsonb_agg(to_jsonb(a) order by a.id) from public.activities a
        where a.id in (select activity_id from logs)), '[]'::jsonb),
      'projects', coalesce((select jsonb_agg(to_jsonb(p) order by p.id) from projects p), '[]'::jsonb),
      'stakeholders', coalesce((select jsonb_agg(to_jsonb(s) order by s.id) from public.stakeholders s
        where s.id in (select stakeholder_id from logs union select stakeholder_id from projects)), '[]'::jsonb)
    )
  ) into snapshot;
  return jsonb_pretty(snapshot);
end;
$$;

revoke all on function public.kpi_monthly_backup(integer,integer) from public, anon;
grant execute on function public.kpi_monthly_backup(integer,integer) to authenticated;
