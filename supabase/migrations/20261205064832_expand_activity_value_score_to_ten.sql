alter table public.activities
  drop constraint activities_value_score_check,
  add constraint activities_value_score_check check (value_score between 1 and 10);

CREATE OR REPLACE FUNCTION public.kpi_set_activity_value(p_activity_id integer, p_value_score integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role','');
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'تنظیم Value فقط برای مدیریت مجاز است.' using errcode='42501'; end if;
  if p_value_score is null or p_value_score not between 1 and 10 then raise exception 'Value باید عدد صحیح بین ۱ تا ۱۰ باشد.' using errcode='22023'; end if;
  update public.activities set value_score=p_value_score where id=p_activity_id and active;
  if not found then raise exception 'نوع فعالیت فعال پیدا نشد.' using errcode='22023'; end if;
  return jsonb_build_object('activity_id',p_activity_id,'value_score',p_value_score);
end $function$;
