-- Accept six-character passwords across account creation and mandatory password changes.
CREATE OR REPLACE FUNCTION public.kpi_create_account(p_email text, p_password text, p_role text DEFAULT 'expert'::text, p_employee_no text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare target uuid; eid integer; em text:=lower(btrim(p_email));
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'ساخت حساب فقط برای ادمین مجاز است.' using errcode='42501'; end if;
  if em is null or em !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' then raise exception 'ایمیل معتبر وارد کنید.' using errcode='22023'; end if;
  if p_password is null or length(p_password)<6 then raise exception 'رمز عبور باید حداقل ۶ کاراکتر باشد.' using errcode='22023'; end if;
  if p_role is null or p_role not in ('admin','management','head','expert','engineering_viewer','executive_viewer') then raise exception 'نقش نامعتبر است.' using errcode='22023'; end if;
  if p_role in ('expert','head') or nullif(btrim(p_employee_no),'') is not null then select id into eid from public.personnel where employee_no=btrim(p_employee_no) and active; if eid is null then raise exception 'کد پرسنلی فعال پیدا نشد.' using errcode='22023'; end if; end if;
  if exists(select 1 from auth.users where lower(email)=em) then raise exception 'حسابی با این ایمیل از قبل وجود دارد.' using errcode='23505'; end if;
  insert into auth.users(instance_id,id,aud,role,email,encrypted_password,email_confirmed_at,confirmation_token,recovery_token,email_change,email_change_token_new,created_at,updated_at,raw_app_meta_data,raw_user_meta_data,is_sso_user,is_anonymous)
  values('00000000-0000-0000-0000-000000000000',gen_random_uuid(),'authenticated','authenticated',em,extensions.crypt(p_password,extensions.gen_salt('bf')),now(),'','','','',now(),now(),'{"provider":"email","providers":["email"]}'::jsonb,'{}'::jsonb,false,false)
  returning id into target;
  insert into auth.identities(id,user_id,provider_id,provider,identity_data,last_sign_in_at,created_at,updated_at) values(gen_random_uuid(),target,target::text,'email',jsonb_build_object('sub',target::text,'email',em,'email_verified',true),now(),now(),now());
  insert into engineering_access.members(user_id,role,employee_id) values(target,p_role,eid) on conflict(user_id) do update set role=excluded.role,employee_id=excluded.employee_id;
  return jsonb_build_object('email',em,'role',p_role);
exception when unique_violation then raise exception 'این کد پرسنلی به حساب دیگری متصل است.' using errcode='23505';
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_finish_leadership_password(p_password text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare initial_hash text; current_hash text;
begin
  select p.initial_password_hash,u.encrypted_password into initial_hash,current_hash
    from engineering_access.leadership_profiles p join engineering_access.members m using(user_id)
    join auth.users u on u.id=p.user_id
    where p.user_id=auth.uid() and m.must_change_password
    for update of m;
  if initial_hash is null or current_hash is null or length(p_password) is null
    or octet_length(p_password)>72 or length(p_password)<6
    or extensions.crypt(p_password,initial_hash)=initial_hash
    or extensions.crypt(p_password,current_hash) is distinct from current_hash then
    raise exception 'رمز جدید معتبر نیست یا با رمز اولیه تفاوت ندارد.' using errcode='22023';
  end if;
  update engineering_access.members set must_change_password=false where user_id=auth.uid();
  update engineering_access.leadership_profiles set initial_password_hash=null where user_id=auth.uid();
  return jsonb_build_object('ok',true);
end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_finish_password_reset(p_password text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  target uuid:=auth.uid();
  initial_hash text;
begin
  if p_password is null or length(p_password)<6 or octet_length(p_password)>72 then
    raise exception 'رمز جدید باید حداقل ۶ کاراکتر و حداکثر ۷۲ بایت باشد.' using errcode='22023';
  end if;

  -- Serialize completion with a reset for this user.
  perform 1 from auth.users where id=target and deleted_at is null for update;
  if not found or not engineering_access.has_current_session(target) then
    raise exception 'با آخرین رمز موقت دوباره وارد شوید.' using errcode='42501';
  end if;
  select temporary_hash into initial_hash from engineering_access.password_resets where user_id=target;
  if initial_hash is null or extensions.crypt(p_password,initial_hash)=initial_hash then
    raise exception 'رمز جدید باید با رمز موقت تفاوت داشته باشد.' using errcode='22023';
  end if;

  update auth.users
  set encrypted_password=extensions.crypt(p_password,extensions.gen_salt('bf')),updated_at=now()
  where id=target;
  update engineering_access.password_resets set temporary_hash=null where user_id=target;
  update engineering_access.members set must_change_password=false where user_id=target;

  -- Other sessions may have signed in with the same temporary password.
  delete from auth.sessions where user_id=target and id<>(auth.jwt()->>'session_id')::uuid;
  return jsonb_build_object('ok',true);
end;
$function$;
