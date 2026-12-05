-- Administrators and the engineering deputy may maintain document review standards.
CREATE OR REPLACE FUNCTION public.kpi_save_document_review_rule(p_project_type text, p_document_type text, p_value integer, p_effort integer, p_hours numeric, p_version integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare result engineering_access.document_review_matrix;
begin
  if coalesce(public.kpi_access()->>'role','') not in ('admin','engineering_viewer') then
    raise exception 'ویرایش ماتریس فقط برای ادمین و معاون مدیر در امور مهندسی مجاز است.' using errcode='42501';
  end if;
  if p_value is null or p_value not between 1 and 10 or p_effort is null or p_effort not between 1 and 10
    or p_hours is null or p_hours<=0 or p_hours>=100000000 or p_hours<>round(p_hours,2) then
    raise exception 'Value و Effort باید عدد صحیح ۱ تا ۱۰ و نفرساعت معیار عدد مثبت با حداکثر دو رقم اعشار باشد.' using errcode='22023';
  end if;
  update engineering_access.document_review_matrix
  set value_score=p_value,effort_score=p_effort,standard_hours=p_hours,version=version+1,updated_at=clock_timestamp()
  where project_type_code=p_project_type and document_type_code=p_document_type and version=p_version
  returning * into result;
  if not found then raise exception 'ردیف پیدا نشد یا تغییر کرده است. ماتریس را تازه کنید.' using errcode='40001'; end if;
  return to_jsonb(result);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_set_document_project_type(p_project integer, p_type text, p_previous_type text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare result text;
begin
  if coalesce(public.kpi_access()->>'role','') not in ('admin','engineering_viewer') then
    raise exception 'تعیین نوع پروژه فقط برای ادمین و معاون مدیر در امور مهندسی مجاز است.' using errcode='42501';
  end if;
  if p_type is not null and not exists(select 1 from engineering_access.document_project_types where code=p_type) then
    raise exception 'نوع پروژه معتبر نیست.' using errcode='22023';
  end if;
  update public.projects set document_project_type=p_type
  where id=p_project and active and document_project_type is not distinct from p_previous_type
  returning document_project_type into result;
  if not found then raise exception 'پروژه پیدا نشد یا تغییر کرده است. فهرست را تازه کنید.' using errcode='40001'; end if;
  return jsonb_build_object('type',result);
end $function$;
