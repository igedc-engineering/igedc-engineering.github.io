create function engineering_access.assert_report_edit_deadline(p_actor jsonb,p_employee integer,p_year integer,p_month integer)
returns void
language plpgsql
set search_path = ''
as $function$
declare cutoff timestamptz;
begin
  if p_actor->>'role'='admin' then return; end if;
  perform pg_advisory_xact_lock(192780,p_year*100+p_month);
  select deadline_at into cutoff from engineering_access.report_deadlines
  where (period_year,period_month)=(p_year,p_month);
  if cutoff is not null and clock_timestamp()>=cutoff
    and not exists (select 1 from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(p_employee,p_year,p_month))
    and not exists (select 1 from public.monthly_submissions s
      where (s.employee_id,s.period_year,s.period_month)=(p_employee,p_year,p_month)
        and s.status='draft' and s.rejection_reason is not null) then
    raise exception 'مهلت ثبت و ویرایش گزارش به پایان رسیده است.' using errcode='22023';
  end if;
end;
$function$;
revoke all on function engineering_access.assert_report_edit_deadline(jsonb,integer,integer,integer) from public, anon, authenticated, service_role;

