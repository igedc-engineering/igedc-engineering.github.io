create or replace function public.kpi_scoped_report(p_year integer default null,p_month integer default null,
  p_department integer default null,p_employee integer default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  actor_role text:=actor->>'role';
  actor_employee integer:=(actor->>'employee_id')::integer;
  actor_department integer:=(actor->>'department_id')::integer;
  permissions jsonb:=coalesce(actor->'permissions','[]'::jsonb);
  result jsonb;
begin
  if actor_role is null or not permissions ?| array['organization','units','people','projects','stakeholders','activities','sources'] then
    raise exception 'مشاهدهٔ گزارش برای این سطح مجاز نیست.' using errcode='42501';
  end if;
  if (p_department is not null and not permissions ? 'units')
    or (p_employee is not null and not permissions ? 'people') then
    raise exception 'این فیلتر برای سطح دسترسی شما فعال نیست.' using errcode='42501';
  end if;

  if p_year is null and p_month is null then
    return coalesce((select jsonb_agg(jsonb_build_object('year',period_year,'month',period_month)
       order by period_year desc,period_month desc)
      from (
        select distinct s.period_year,s.period_month
        from public.monthly_submissions s join public.personnel p on p.id=s.employee_id
        where (s.status='submitted' or (actor_role='management' and permissions ? 'organization' and s.status='pending_review'))
          and (actor_role<>'expert' or p.id=actor_employee)
          and (actor_role<>'head' or p.department_id=actor_department)
      ) periods),'[]'::jsonb);
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;

  with staff as (
    select p.id,p.name_en,p.department_id,p.active
    from public.personnel p
    where (actor_role<>'expert' or p.id=actor_employee)
      and (actor_role<>'head' or p.department_id=actor_department)
      and (p_department is null or p.department_id=p_department)
  ), finalized as (
    select s.employee_id,p.department_id from public.monthly_submissions s join staff p on p.id=s.employee_id
    where (s.period_year,s.period_month,s.status)=(p_year,p_month,'submitted')
      and (p_employee is null or s.employee_id=p_employee)
  ), entries as (
    select l.*,f.department_id,
      coalesce(e.effort_score,a.effort_score,0) as effort,
      coalesce(a.value_score,0) as value
    from finalized f join public.activity_logs l on l.employee_id=f.employee_id
    left join public.activities a on a.id=l.activity_id
    left join engineering_access.department_activity_effort e on e.department_id=f.department_id and e.activity_id=a.id
    where (l.period_year,l.period_month)=(p_year,p_month)
  ), pending as (
    select s.employee_id from public.monthly_submissions s join staff p on p.id=s.employee_id
    where actor_role='management' and permissions ? 'organization'
      and (s.period_year,s.period_month,s.status)=(p_year,p_month,'pending_review')
      and (p_employee is null or s.employee_id=p_employee)
  ), trend as (
    select period.ym, (
      select sum(l.hours) from public.monthly_submissions s
      join staff p on p.id=s.employee_id
      left join public.activity_logs l on (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      where s.status='submitted' and s.period_year=period.ym/12 and s.period_month=period.ym%12+1
        and (p_employee is null or s.employee_id=p_employee)
    ) hours
    from generate_series(p_year*12+p_month-6,p_year*12+p_month-1) period(ym)
    where actor_role='management' and permissions ? 'organization'
  ), counts as (
    select employee_id,sum(hours) hours,count(*) activities,coalesce(sum(doc_count),0) documents
    from entries group by employee_id
  ), unit_counts as (
    select d.id,d.name_fa as name,count(f.employee_id) as reports,coalesce(sum(c.hours),0) as hours,
      coalesce(sum(c.activities),0) as activities,coalesce(sum(c.documents),0) as documents
    from public.departments d
    join (select distinct department_id from staff) scope on scope.department_id=d.id
    left join finalized f on f.department_id=d.id
    left join counts c on c.employee_id=f.employee_id
    group by d.id,d.name_fa
  ), people_counts as (
    select p.id,p.name_en as name,case when permissions ? 'units' then d.name_fa end as unit,
      (f.employee_id is not null) as submitted,coalesce(c.hours,0) as hours,
      coalesce(c.activities,0) as activities,coalesce(c.documents,0) as documents
    from staff p left join public.departments d on d.id=p.department_id
    left join finalized f on f.employee_id=p.id left join counts c on c.employee_id=p.id
    where (p.active or f.employee_id is not null) and (p_employee is null or p.id=p_employee)
  ), breakdowns as (
    select dimension.kind,dimension.id,dimension.name,sum(l.hours) hours,count(*) activities,
      coalesce(sum(l.doc_count),0) documents,sum(l.effort) effort,sum(l.value) value
    from entries l
    left join public.activities a on a.id=l.activity_id
    left join public.projects pr on pr.id=l.project_id
    left join public.stakeholders s on s.id=l.stakeholder_id
    cross join lateral (values
      ('activities',a.id,concat_ws(' / ',a.general_fa,nullif(a.specific_title,''))),
      ('projects',pr.id,pr.name_fa),
      ('stakeholders',s.id,s.name_fa),
      ('sources',null,l.source)) dimension(kind,id,name)
    where permissions ? dimension.kind
    group by dimension.kind,dimension.id,dimension.name
  )
  select jsonb_strip_nulls(jsonb_build_object(
    'organization',case when permissions ? 'organization' then
      (select jsonb_build_object('reports',(select count(*) from finalized),
        'hours',coalesce(sum(hours),0),'activities',count(*),'documents',coalesce(sum(doc_count),0),
        'effort',coalesce(sum(effort),0),'value',coalesce(sum(value),0)) from entries) end,
    'management_summary',case when actor_role='management' and permissions ? 'organization' then
      jsonb_build_object(
        'eligible',(select count(*) from staff p
          where (p_employee is null or p.id=p_employee)
            and (p.active or exists(select 1 from finalized f where f.employee_id=p.id))),
        'pending_reports',(select count(*) from pending),
        'pending_hours',(select coalesce(sum(l.hours),0) from pending p
          join public.activity_logs l on l.employee_id=p.employee_id
          where (l.period_year,l.period_month)=(p_year,p_month)),
        'trend',(select jsonb_agg(jsonb_build_object('year',ym/12,'month',ym%12+1,'hours',hours)
          order by ym) from trend)
      ) end,
    'units',case when permissions ? 'units' then coalesce((select jsonb_agg(to_jsonb(u) order by u.name) from unit_counts u),'[]') end,
    'people',case when permissions ? 'people' then coalesce((select jsonb_agg(to_jsonb(p) order by p.name,p.id) from people_counts p),'[]') end,
    'details',case when p_employee is not null and permissions ? 'people' then coalesce((
      select jsonb_agg(jsonb_build_object(
        'source',case when permissions ? 'sources' then l.source end,'hours',l.hours,'documents',l.doc_count,'letter_number',l.letter_number,
        'no_letter_number',l.no_letter_number,'letter_date',l.letter_date,'notes',l.notes,
        'activity',case when permissions ? 'activities' then concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')) end,
        'project',case when permissions ? 'projects' then pr.name_fa end,
        'stakeholder',case when permissions ? 'stakeholders' then s.name_fa end) order by l.id)
      from entries l left join public.activities a on a.id=l.activity_id
      left join public.projects pr on pr.id=l.project_id left join public.stakeholders s on s.id=l.stakeholder_id
    ),'[]') end
  ))||coalesce((
    select jsonb_object_agg(kind,rows) from (
      select kind,jsonb_agg(to_jsonb(b)-'kind' order by hours desc,name,id) rows from breakdowns b group by kind
    ) by_kind
  ),'{}') into result;
  return result;
end;
$$;
