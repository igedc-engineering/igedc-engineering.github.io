create table if not exists engineering_access.report_deadlines (
  period_year integer not null check (period_year between 1300 and 1500),
  period_month integer not null check (period_month between 1 and 12),
  deadline_at timestamptz not null,
  primary key (period_year, period_month)
);
alter table engineering_access.report_deadlines enable row level security;
revoke all on engineering_access.report_deadlines from public, anon, authenticated;

create or replace function public.kpi_report_deadline(p_year integer, p_month integer)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  cutoff timestamptz;
begin
  if coalesce(public.kpi_access()->>'role','') not in ('admin','expert') then
    raise exception 'دسترسی به مهلت گزارش مجاز نیست.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;
  select deadline_at into cutoff
    from engineering_access.report_deadlines where period_year=p_year and period_month=p_month;
  return jsonb_build_object('deadline_at',cutoff,'server_now',clock_timestamp(),
    'tehran_local',to_char(cutoff at time zone 'Asia/Tehran','YYYY-MM-DD"T"HH24:MI'));
end;
$$;

create or replace function public.kpi_set_report_deadline(p_year integer, p_month integer, p_tehran timestamp without time zone)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'تنظیم مهلت فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12
    or (p_tehran is not null and not isfinite(p_tehran)) then
    raise exception 'دوره یا زمان مهلت نامعتبر است.' using errcode='22023';
  end if;
  perform pg_advisory_xact_lock(192780, p_year*100+p_month);
  if p_tehran is null then
    delete from engineering_access.report_deadlines where period_year=p_year and period_month=p_month;
  else
    insert into engineering_access.report_deadlines(period_year,period_month,deadline_at)
    values (p_year,p_month,p_tehran at time zone 'Asia/Tehran')
    on conflict (period_year,period_month) do update set deadline_at=excluded.deadline_at;
  end if;
  return public.kpi_report_deadline(p_year,p_month);
end;
$$;

create or replace function engineering_access.enforce_report_deadline()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  cutoff timestamptz;
begin
  if new.status is distinct from 'submitted' then return new; end if;
  if tg_op='UPDATE' then
    if old.status='submitted' then return new; end if;
  end if;
  if (public.kpi_access()->>'role') is distinct from 'expert' then return new; end if;
  perform pg_advisory_xact_lock(192780, new.period_year*100+new.period_month);
  select deadline_at into cutoff from engineering_access.report_deadlines
    where period_year=new.period_year and period_month=new.period_month;
  if cutoff is not null and clock_timestamp() >= cutoff then
    raise exception 'مهلت ارسال نهایی این گزارش به پایان رسیده است.' using errcode='22023';
  end if;
  return new;
end;
$$;

create or replace trigger enforce_report_deadline
before insert or update of status on public.monthly_submissions
for each row execute function engineering_access.enforce_report_deadline();

revoke all on function engineering_access.enforce_report_deadline() from public, anon, authenticated;
revoke all on function public.kpi_report_deadline(integer,integer) from public, anon;
revoke all on function public.kpi_set_report_deadline(integer,integer,timestamp without time zone) from public, anon;
grant execute on function public.kpi_report_deadline(integer,integer) to authenticated;
grant execute on function public.kpi_set_report_deadline(integer,integer,timestamp without time zone) to authenticated;
