insert into public.projects (name_fa, active)
select 'سایر موارد', true
where not exists (select 1 from public.projects where name_fa='سایر موارد');

update public.projects set active=true where name_fa='سایر موارد' and not active;

create or replace function engineering_access.require_activity_project()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.project_id is null then
    raise exception 'پروژه را انتخاب کنید. برای فعالیت بدون پروژه «سایر موارد» را انتخاب کنید.'
      using errcode='23502';
  end if;
  return new;
end;
$$;

create trigger kpi_require_activity_project
before insert or update of project_id on public.activity_logs
for each row execute function engineering_access.require_activity_project();
