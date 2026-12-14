create function public.kpi_leadership_charts(p_year integer, p_month integer,
  p_department integer default null, p_employee integer default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  actor jsonb := public.kpi_access();
  actor_role text := actor->>'role';
  permissions jsonb := coalesce(actor->'permissions', '[]'::jsonb);
  selected integer;
  result jsonb;
begin
  if auth.uid() is null or coalesce(actor_role, '') not in ('engineering_viewer', 'management', 'executive_viewer')
    or not permissions ?| array['organization', 'units', 'activities'] then
    raise exception 'مشاهدهٔ نمودار برای این نقش مجاز نیست.' using errcode = '42501';
  end if;
  if (p_department is not null and not permissions ? 'units')
    or (p_employee is not null and not permissions ? 'people') then
    raise exception 'این فیلتر برای سطح دسترسی شما فعال نیست.' using errcode = '42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode = '22023';
  end if;

  if actor_role <> 'engineering_viewer' and not engineering_access.monthly_summary_is_approved(p_year, p_month) then
    return jsonb_build_object('awaiting_monthly_approval', true);
  end if;

  selected := p_year*12+p_month-1;
  with months as (
    select period, period/12 as year, period%12+1 as month
    from generate_series(selected-case when permissions ? 'organization' then 5 else 0 end, selected) period
    where actor_role = 'engineering_viewer'
       or engineering_access.monthly_summary_is_approved(period/12, period%12+1)
  ), staff as (
    select p.id, p.department_id, p.active
    from public.personnel p
    where (p_department is null or p.department_id=p_department)
      and (p_employee is null or p.id=p_employee)
  ), submissions as (
    select s.employee_id, s.period_year, s.period_month, m.period, p.department_id, p.active
    from public.monthly_submissions s
    join months m on (m.year,m.month)=(s.period_year,s.period_month)
    join staff p on p.id=s.employee_id
    where s.status='submitted'
  ), entries as (
    select s.period, s.department_id, l.activity_id, l.hours,
      coalesce(a.specific_title, a.general_fa) as title,
      coalesce(l.document_value,a.value_score,0) as value,
      coalesce(l.document_effort,e.effort_score,a.effort_score,0) as effort
    from submissions s
    join public.activity_logs l on (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
    left join public.activities a on a.id=l.activity_id
    left join engineering_access.department_activity_effort e on (e.activity_id,e.department_id)=(l.activity_id,s.department_id)
  ), monthly as (
    select m.year, m.month, sum(e.hours) as hours, count(e.period) as activities,
      sum(e.value) filter (where e.value>0 and e.effort>0) as value,
      sum(e.effort) filter (where e.value>0 and e.effort>0) as effort
    from months m left join entries e using (period) group by m.year,m.month
  ), points as (
    select coalesce(nullif(e.title,''), 'فعالیت') as title, e.value, e.effort,
      sum(e.hours) as hours, count(*) as activities
    from entries e where e.period=selected and e.value between 1 and 10 and e.effort between 1 and 10
    group by e.activity_id,e.title,e.value,e.effort
  )
  select jsonb_strip_nulls(jsonb_build_object(
    'monthly',case when permissions ? 'organization' then
      coalesce((select jsonb_agg(to_jsonb(m) order by m.year,m.month) from monthly m),'[]'::jsonb) end,
    'coverage',case when permissions ? 'organization' then jsonb_build_object(
      'eligible',(select count(*) from staff where active),
      'submitted',(select count(*) from submissions where period=selected and active)) end,
    'capacity',case when permissions ? 'units' then coalesce((
      select jsonb_object_agg(q.department_id::text,q.headcount)
      from (select department_id,count(*) as headcount from staff where active and department_id is not null group by department_id) q
    ),'{}'::jsonb) end,
    'points',case when permissions ? 'activities' then
      coalesce((select jsonb_agg(to_jsonb(p) order by p.hours desc,p.title,p.value,p.effort) from points p),'[]'::jsonb) end
  )) into result;
  return result;
end;
$$;

revoke all on function public.kpi_leadership_charts(integer,integer,integer,integer) from public,anon,authenticated;
grant execute on function public.kpi_leadership_charts(integer,integer,integer,integer) to authenticated;
