-- Expose the authentication timestamp through the existing administrator-only account list.
CREATE OR REPLACE FUNCTION public.kpi_accounts()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare result jsonb;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'مشاهدهٔ حساب‌ها فقط برای ادمین مجاز است.' using errcode='42501';
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
    'user_id',u.id,'last_sign_in_at',u.last_sign_in_at,
    'username',case when u.email like '%@staff.engkpi.invalid' then split_part(u.email,'@',1) else u.email end,
    'role',coalesce(m.role,'none'),'employee_id',m.employee_id,'employee_no',p.employee_no,
    'name',coalesce(lp.display_name,p.name_en),'department',d.name_fa,'active',p.active,
    'leadership_title',lp.position_title,'password_issued',nullif(u.encrypted_password,'') is not null,
    'must_change_password',coalesce(m.must_change_password,false) or r.temporary_hash is not null,
    'can_reset_password',nullif(u.email,'') is not null and not coalesce(u.is_sso_user,false) and not coalesce(u.is_anonymous,false),
    'is_self',u.id=auth.uid()
  ) order by coalesce(m.role,'none'),coalesce(p.employee_no,u.email)),'[]'::jsonb)
  into result
  from auth.users u
  left join engineering_access.members m on m.user_id=u.id
  left join engineering_access.password_resets r on r.user_id=u.id
  left join engineering_access.leadership_profiles lp on lp.user_id=u.id
  left join public.personnel p on p.id=m.employee_id
  left join public.departments d on d.id=p.department_id
  where u.deleted_at is null;
  return result;
end;
$function$;

revoke execute on function public.kpi_accounts() from public, anon;
grant execute on function public.kpi_accounts() to authenticated;
