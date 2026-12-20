create schema if not exists engineering_birthdays;
revoke all on schema engineering_birthdays from public, anon, authenticated;
grant usage on schema engineering_birthdays to authenticated;

create table engineering_birthdays.staff_birthdays (
  id bigint generated always as identity primary key,
  employee_id integer unique references public.personnel(id) on delete set null,
  display_name text not null unique check (length(btrim(display_name)) between 1 and 200),
  birth_month smallint not null check (birth_month between 1 and 12),
  birth_day smallint not null check (birth_day between 1 and case when birth_month <= 6 then 31 else 30 end)
);
alter table engineering_birthdays.staff_birthdays enable row level security;
revoke all on engineering_birthdays.staff_birthdays from public, anon, authenticated;

create index staff_birthdays_month_day_idx on engineering_birthdays.staff_birthdays(birth_month, birth_day);

create function engineering_birthdays.persian_month_day(p_date date)
returns integer[]
language plpgsql immutable strict
set search_path = ''
as $$
declare
  gy integer := extract(year from p_date)::integer;
  gm integer := extract(month from p_date)::integer;
  gd integer := extract(day from p_date)::integer;
  offsets integer[] := array[0,31,59,90,120,151,181,212,243,273,304,334];
  gy2 integer;
  days integer;
begin
  gy2 := gy + case when gm > 2 then 1 else 0 end;
  days := 355666 + 365 * gy + (gy2+3)/4 - (gy2+99)/100 + (gy2+399)/400 + gd + offsets[gm];
  days := (days % 12053) % 1461;
  if days > 365 then
    days := (days-1) % 365;
  end if;
  if days < 186 then return array[1+days/31,1+days%31]; end if;
  return array[7+(days-186)/30,1+(days-186)%30];
end
$$;
revoke all on function engineering_birthdays.persian_month_day(date) from public, anon, authenticated;

create function engineering_birthdays.today()
returns jsonb
language plpgsql stable security definer
set search_path = ''
as $$
declare
  access jsonb;
  md integer[];
  employee integer;
  local_date date;
begin
  if auth.uid() is null then return '[]'::jsonb; end if;
  access := public.kpi_access();
  if coalesce(access->>'role','') not in ('admin','expert','head','engineering_viewer','management','executive_viewer','secretary') then
    return '[]'::jsonb;
  end if;
  employee := (access->>'employee_id')::integer;
  local_date := (current_timestamp at time zone 'Asia/Tehran')::date;
  md := engineering_birthdays.persian_month_day(local_date);
  return coalesce((
    select jsonb_agg(jsonb_build_object('display_name',b.display_name,'is_self',coalesce(b.employee_id=employee,false)) order by coalesce(b.employee_id=employee,false) desc,b.display_name)
    from engineering_birthdays.staff_birthdays b
    left join public.personnel p on p.id=b.employee_id
    where b.birth_month=md[1] and b.birth_day=md[2] and (b.employee_id is null or p.active)
  ),'[]'::jsonb);
end
$$;
revoke all on function engineering_birthdays.today() from public, anon, authenticated;
grant execute on function engineering_birthdays.today() to authenticated;

create function public.kpi_birthdays_today()
returns jsonb language sql stable security invoker
set search_path = ''
as $$ select engineering_birthdays.today(); $$;
revoke all on function public.kpi_birthdays_today() from public, anon, authenticated;
grant execute on function public.kpi_birthdays_today() to authenticated;
