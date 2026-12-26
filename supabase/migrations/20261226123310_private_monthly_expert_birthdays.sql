-- Monthly birthday list: current month in Tehran, expert accounts only.
CREATE OR REPLACE FUNCTION engineering_birthdays.this_month()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
  access jsonb;
  md integer[];
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'دسترسی به فهرست تولدها مجاز نیست.' USING ERRCODE='42501';
  END IF;
  access := public.kpi_access();
  IF access->>'role' IS DISTINCT FROM 'expert' THEN
    RAISE EXCEPTION 'دسترسی به فهرست تولدها مجاز نیست.' USING ERRCODE='42501';
  END IF;
  md := engineering_birthdays.persian_month_day((current_timestamp AT TIME ZONE 'Asia/Tehran')::date);
  RETURN jsonb_build_object(
    'month',md[1],
    'birthdays',coalesce((
      SELECT jsonb_agg(jsonb_build_object('display_name',b.display_name,'birth_month',b.birth_month,'birth_day',b.birth_day)
        ORDER BY b.birth_day,b.display_name)
      FROM engineering_birthdays.staff_birthdays b
      JOIN public.personnel p ON p.id=b.employee_id AND p.active
      WHERE b.birth_month=md[1]
        AND EXISTS(SELECT 1 FROM engineering_access.members m WHERE m.employee_id=b.employee_id AND m.role='expert')
    ),'[]'::jsonb)
  );
END;
$function$;

REVOKE ALL ON FUNCTION engineering_birthdays.this_month() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION engineering_birthdays.this_month() TO authenticated;

CREATE OR REPLACE FUNCTION public.kpi_birthdays_this_month()
RETURNS jsonb
LANGUAGE sql
STABLE
SET search_path TO ''
AS $function$ SELECT engineering_birthdays.this_month(); $function$;

REVOKE ALL ON FUNCTION public.kpi_birthdays_this_month() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.kpi_birthdays_this_month() TO authenticated;