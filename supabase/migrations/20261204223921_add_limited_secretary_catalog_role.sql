alter table engineering_access.members drop constraint members_role_check;
alter table engineering_access.members add constraint members_role_check
  check (role in ('admin','management','head','expert','engineering_viewer','executive_viewer','secretary'));

CREATE OR REPLACE FUNCTION public.kpi_access()
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select coalesce((
    select case
      when r.user_id is not null and not engineering_access.has_current_session(u.id) then '{}'::jsonb
      when r.temporary_hash is not null then jsonb_build_object(
        'must_change_password',true,'password_reset',true,'employee_no',p.employee_no)
      when m.role is null or (m.role in ('expert','head') and p.active is distinct from true) then '{}'::jsonb
      when m.must_change_password then jsonb_build_object(
        'must_change_password',true,'employee_no',p.employee_no,'leadership',lp.user_id is not null)
      else jsonb_build_object(
        'role',m.role,'permissions',coalesce(to_jsonb(rp.permissions),'[]'::jsonb),'employee_id',m.employee_id,'employee_no',coalesce(p.employee_no,case when m.role='secretary' then u.raw_app_meta_data->>'employee_no' end),'department',d.name_fa,
        'department_id',d.id,'must_change_password',false,'display_name',coalesce(lp.display_name,case when m.role='secretary' then u.raw_app_meta_data->>'display_name' end),'position_title',lp.position_title)
    end
    from auth.users u
    left join engineering_access.members m on m.user_id=u.id
    left join engineering_access.role_permissions rp on rp.role=m.role
    left join engineering_access.password_resets r on r.user_id=u.id
    left join engineering_access.leadership_profiles lp on lp.user_id=u.id
    left join public.personnel p on p.id=m.employee_id
    left join public.departments d on d.id=p.department_id
    where u.id=auth.uid() and u.deleted_at is null
  ), '{}'::jsonb);
$function$;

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
    'role',coalesce(m.role,'none'),'employee_id',m.employee_id,'employee_no',coalesce(p.employee_no,case when m.role='secretary' then u.raw_app_meta_data->>'employee_no' end),
    'name',coalesce(lp.display_name,p.name_en,case when m.role='secretary' then u.raw_app_meta_data->>'display_name' end),'department',d.name_fa,'active',p.active,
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

CREATE OR REPLACE FUNCTION public.kpi_provision_employee_account(p_employee_no text, p_role text DEFAULT 'expert'::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare emp text:=btrim(p_employee_no); em text; wanted_role text:=coalesce(p_role,'expert'); eid integer; target uuid; old_email text; changed boolean:=false; actor text:=coalesce(public.kpi_access()->>'role','');
begin
  if actor not in ('admin','secretary') then raise exception 'مدیریت حساب پرسنلی مجاز نیست.' using errcode='42501'; end if;
  if emp is null or emp !~ '^[0-9]+$' then raise exception 'کد پرسنلی باید فقط شامل رقم باشد.' using errcode='22023'; end if;
  if wanted_role not in ('expert','head') then raise exception 'برای حساب پرسنلی فقط نقش کارشناس یا رییس دپارتمان مجاز است.' using errcode='22023'; end if;
  select id into eid from public.personnel where employee_no=emp and active;
  if eid is null then raise exception 'کد پرسنلی فعال پیدا نشد.' using errcode='22023'; end if;
  em:=emp||'@staff.engkpi.invalid';
  select m.user_id,u.email into target,old_email from engineering_access.members m join auth.users u on u.id=m.user_id where m.employee_id=eid and u.deleted_at is null and coalesce(u.is_sso_user,false)=false for update of m;
  if actor='secretary' and target is not null and not exists(
    select 1 from engineering_access.members where user_id=target and employee_id=eid and role in ('expert','head')
  ) then raise exception 'تغییر این حساب مجاز نیست.' using errcode='42501'; end if;
  if target is null then
    if exists(select 1 from auth.users where lower(email)=lower(em) and deleted_at is null) then raise exception 'این نام کاربری از قبل به حساب دیگری متصل است؛ بررسی دستی لازم است.' using errcode='23505'; end if;
    target:=gen_random_uuid();
    insert into auth.users(instance_id,id,aud,role,email,encrypted_password,email_confirmed_at,confirmation_token,recovery_token,email_change,email_change_token_new,created_at,updated_at,raw_app_meta_data,raw_user_meta_data,is_sso_user,is_anonymous)
    values('00000000-0000-0000-0000-000000000000',target,'authenticated','authenticated',em,case when actor='admin' then extensions.crypt(emp,extensions.gen_salt('bf')) end,now(),'','','','',now(),now(),'{"provider":"email","providers":["email"]}'::jsonb,jsonb_build_object('employee_no',emp),false,false);
    insert into auth.identities(id,user_id,provider_id,provider,identity_data,last_sign_in_at,created_at,updated_at) values(gen_random_uuid(),target,target::text,'email',jsonb_build_object('sub',target::text,'email',em,'email_verified',true),null,now(),now());
    changed:=true;
  elsif actor='admin' and old_email is distinct from em then
    if exists(select 1 from auth.users where lower(email)=lower(em) and id<>target and deleted_at is null) then raise exception 'نام کاربری کد پرسنلی از قبل استفاده شده است.' using errcode='23505'; end if;
    update auth.users set email=em,encrypted_password=extensions.crypt(emp,extensions.gen_salt('bf')),email_confirmed_at=coalesce(email_confirmed_at,now()),updated_at=now(),raw_user_meta_data=coalesce(raw_user_meta_data,'{}'::jsonb)||jsonb_build_object('employee_no',emp),confirmation_token=coalesce(confirmation_token,''),recovery_token=coalesce(recovery_token,''),email_change=coalesce(email_change,''),email_change_token_new=coalesce(email_change_token_new,'') where id=target;
    update auth.identities set provider_id=target::text,identity_data=coalesce(identity_data,'{}'::jsonb)||jsonb_build_object('sub',target::text,'email',em,'email_verified',true),updated_at=now() where user_id=target and provider='email';
    if not found then insert into auth.identities(id,user_id,provider_id,provider,identity_data,last_sign_in_at,created_at,updated_at) values(gen_random_uuid(),target,target::text,'email',jsonb_build_object('sub',target::text,'email',em,'email_verified',true),null,now(),now()); end if;
    changed:=true;
  end if;
  insert into engineering_access.members(user_id,role,employee_id,must_change_password) values(target,wanted_role,eid,changed)
  on conflict(user_id) do update set role=excluded.role,employee_id=excluded.employee_id,must_change_password=case when changed then true else engineering_access.members.must_change_password end;
  return jsonb_build_object('username',emp,'role',wanted_role,'must_change_password',(select m.must_change_password from engineering_access.members m where m.user_id=target));
exception when unique_violation then raise exception 'این کد پرسنلی یا نام کاربری به حساب دیگری متصل است.' using errcode='23505';
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_catalog(p_kind text, p_action text DEFAULT 'list'::text, p_id integer DEFAULT NULL::integer, p_name text DEFAULT NULL::text, p_meta jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare tab text; result jsonb; rid integer; label text:=nullif(btrim(p_name),''); emp text:=nullif(btrim(p_meta->>'employee_no'),''); dep integer; st integer; contract text:=nullif(btrim(p_meta->>'contract_no'),''); r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; depts integer[]; target_dept integer;
begin
if r not in ('admin','secretary') then raise exception 'مدیریت فهرست‌ها مجاز نیست.' using errcode='42501'; end if;
if r='head' then
  select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
  if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
  select coalesce(array_agg(d.id order by d.id),array[my_dept]) into depts from public.departments d where d.discipline_code=(select discipline_code from public.departments where id=my_dept) and d.active;
  depts:=depts||my_dept;
end if;
tab:=case p_kind when 'personnel' then 'personnel' when 'projects' then 'projects' when 'stakeholders' then 'stakeholders' when 'departments' then 'departments' end;
if tab is null then raise exception 'فهرست نامعتبر است.' using errcode='22023'; end if;
if p_action='list' then
 if p_kind='personnel' then select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name_en,'active',p.active,'employee_no',p.employee_no,'department',d.name_fa,'department_id',p.department_id,'staff_role',m.role) order by p.active desc,p.name_en,p.id),'[]'::jsonb) into result from public.personnel p join public.departments d on d.id=p.department_id left join engineering_access.members m on m.employee_id=p.id where r<>'head' or p.department_id=any(depts);
 elsif p_kind='projects' then select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name_fa,'active',p.active,'contract_no',p.contract_no,'stakeholder',s.name_fa) order by p.active desc,p.name_fa,p.id),'[]'::jsonb) into result from public.projects p left join public.stakeholders s on s.id=p.stakeholder_id;
 elsif p_kind='departments' then select coalesce(jsonb_agg(jsonb_build_object('id',d.id,'name',d.name_fa,'active',d.active) order by d.active desc,d.name_fa,d.id),'[]'::jsonb) into result from public.departments d where r<>'head' or d.id=any(depts);
 else execute format('select coalesce(jsonb_agg(jsonb_build_object(''id'',id,''name'',name_fa,''active'',active) order by active desc,name_fa,id),''[]''::jsonb) from public.%I',tab) into result; end if;
 return result;
end if;
if p_kind='departments' then raise exception 'ویرایش این فهرست در این فرم مجاز نیست.' using errcode='42501'; end if;
if r='head' then
  if not (p_kind='personnel' and p_action in ('add','archive','restore')) then raise exception 'رییس دپارتمان فقط می‌تواند کارشناسان واحد خود را مدیریت کند.' using errcode='42501'; end if;
  if p_action='add' then target_dept:=(p_meta->>'department_id')::integer; end if;
  if p_action in ('archive','restore') then select department_id into target_dept from public.personnel where id=p_id; end if;
  if target_dept is null or not (target_dept=any(depts)) then raise exception 'فقط کارشناسان واحد خودتان قابل مدیریت‌اند.' using errcode='42501'; end if;
end if;
perform pg_advisory_xact_lock(68240,0);
if r='secretary' and p_kind='personnel' and p_action in ('archive','restore','staff_role') then
  select employee_no into emp from public.personnel where id=p_id;
  if emp is null then raise exception 'کارشناس انتخاب‌شده پیدا نشد.' using errcode='22023'; end if;
end if;
if p_action='staff_role' and p_kind='personnel' and r='secretary' then
 return public.kpi_provision_employee_account(emp,p_meta->>'staff_role');
elsif p_action in ('archive','restore') then
 execute format('update public.%I set active=$1 where id=$2 returning id',tab) into rid using p_action='restore',p_id;
 if rid is null then raise exception 'مورد انتخاب‌شده پیدا نشد.' using errcode='22023'; end if;
elsif p_action='add' then
 if label is null or length(label)>250 or length(emp)>40 or length(contract)>100 then raise exception 'نام و طول مشخصات را بررسی کنید.' using errcode='22023'; end if;
 if p_kind='personnel' then
  dep:=(p_meta->>'department_id')::integer;
  if exists(select 1 from engineering_access.members membership join auth.users account on account.id=membership.user_id
    where membership.role='secretary' and account.deleted_at is null and account.raw_app_meta_data->>'employee_no'=emp)
  then raise exception 'این کد برای حساب منشی رزرو شده است.' using errcode='23505'; end if;
  if emp is null or not exists(select 1 from public.departments where id=dep and active) then raise exception 'کد پرسنلی و دپارتمان فعال الزامی است.' using errcode='22023'; end if;
  insert into public.personnel(employee_no,name_en,department_id,discipline_code) select emp,label,id,discipline_code from public.departments where id=dep returning id into rid;
  if r='secretary' then
    if coalesce(p_meta->>'staff_role','') not in ('expert','head') then
      raise exception 'نقش کارشناس یا رئیس واحد را انتخاب کنید.' using errcode='22023';
    end if;
    perform public.kpi_provision_employee_account(emp,p_meta->>'staff_role');
  end if;
 elsif p_kind='projects' then
  st:=(p_meta->>'stakeholder_id')::integer;
  if st is not null and not exists(select 1 from public.stakeholders where id=st and active) then raise exception 'ذینفع پروژه باید فعال باشد.' using errcode='22023'; end if;
  if exists(select 1 from public.projects where lower(btrim(name_fa))=lower(label) and coalesce(btrim(contract_no),'')=coalesce(contract,'')) then raise unique_violation; end if;
  insert into public.projects(name_fa,contract_no,stakeholder_id) values(label,contract,st) returning id into rid;
 else
  if exists(select 1 from public.stakeholders where lower(btrim(name_fa))=lower(label)) then raise unique_violation; end if;
  insert into public.stakeholders(name_fa) values(label) returning id into rid;
 end if;
else raise exception 'عملیات فهرست نامعتبر است.' using errcode='22023'; end if;
return jsonb_build_object('id',rid);
exception when unique_violation then raise exception 'این مورد از قبل وجود دارد. اگر بایگانی شده است، آن را بازیابی کنید.' using errcode='23505';
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_bale_pilot_access()
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select exists(select 1 from engineering_access.members m
    left join public.personnel p on p.id=m.employee_id
    left join public.departments d on d.id=p.department_id
    where m.user_id=auth.uid() and (m.role in ('admin','management','engineering_viewer','executive_viewer','secretary')
      or (m.role in ('expert','head') and p.active and d.active)));
$function$;
