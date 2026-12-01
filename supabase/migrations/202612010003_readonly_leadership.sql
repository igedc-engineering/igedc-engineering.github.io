alter table engineering_access.members drop constraint members_role_check;
alter table engineering_access.members add constraint members_role_check
  check (role in ('admin','management','head','expert','engineering_viewer','executive_viewer'));

create table engineering_access.leadership_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  display_name text not null,
  position_title text not null,
  initial_password_hash text
);
alter table engineering_access.leadership_profiles enable row level security;
revoke all on engineering_access.leadership_profiles from public, anon, authenticated;

create or replace function public.kpi_access()
returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce((select
    case when m.must_change_password then jsonb_build_object(
      'must_change_password',true,'employee_no',p.employee_no,'leadership',lp.user_id is not null)
    else jsonb_build_object(
      'role',m.role,'employee_id',m.employee_id,'employee_no',p.employee_no,'department',d.name_fa,
      'department_id',d.id,'must_change_password',false,'display_name',lp.display_name,'position_title',lp.position_title)
    end from engineering_access.members m
    left join public.personnel p on p.id=m.employee_id
    left join public.departments d on d.id=p.department_id
    left join engineering_access.leadership_profiles lp on lp.user_id=m.user_id
    where m.user_id=auth.uid() and (m.role not in ('expert','head') or p.active)), '{}'::jsonb);
$$;

create or replace function public.kpi_bale_pilot_access()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists(select 1 from engineering_access.members m
    left join public.personnel p on p.id=m.employee_id
    left join public.departments d on d.id=p.department_id
    where m.user_id=auth.uid() and (m.role in ('admin','management','engineering_viewer','executive_viewer')
      or (m.role in ('expert','head') and p.active and d.active)));
$$;

-- Provisioning is used by the database operator. Login stays disabled until the administrator issues a password.
create function engineering_access.provision_leadership_account(
  p_username text,p_name text,p_title text,p_role text
) returns uuid language plpgsql set search_path = '' as $$
declare account_id uuid; email_alias text;
begin
  if p_role is null or p_role not in ('engineering_viewer','executive_viewer')
    or p_username is null or p_username !~ '^[a-z0-9]+$'
    or nullif(btrim(p_name),'') is null or nullif(btrim(p_title),'') is null then
    raise exception 'Invalid leadership identity.' using errcode='22023';
  end if;
  email_alias:=p_username||'@staff.engkpi.invalid';
  insert into auth.users(instance_id,id,aud,role,email,encrypted_password,email_confirmed_at,
    confirmation_token,recovery_token,email_change,email_change_token_new,email_change_token_current,reauthentication_token,
    created_at,updated_at,raw_app_meta_data,raw_user_meta_data,is_sso_user,is_anonymous)
  values('00000000-0000-0000-0000-000000000000',gen_random_uuid(),'authenticated','authenticated',email_alias,null,now(),
    '','','','','','',now(),now(),'{"provider":"email","providers":["email"]}'::jsonb,'{}'::jsonb,false,false)
  returning id into account_id;
  insert into auth.identities(id,user_id,provider_id,provider,identity_data,last_sign_in_at,created_at,updated_at)
  values(gen_random_uuid(),account_id,account_id::text,'email',
    jsonb_build_object('sub',account_id::text,'email',email_alias,'email_verified',true),now(),now(),now());
  insert into engineering_access.members(user_id,role,employee_id,must_change_password)
  values(account_id,p_role,null,true);
  insert into engineering_access.leadership_profiles(user_id,username,display_name,position_title)
  values(account_id,p_username,p_name,p_title);
  return account_id;
end;
$$;
revoke all on function engineering_access.provision_leadership_account(text,text,text,text) from public,anon,authenticated;

create function public.kpi_leadership_credentials(p_username text default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare profile engineering_access.leadership_profiles; secret text; hashed text;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'دسترسی فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  if p_username is null then
    return coalesce((select jsonb_agg(jsonb_build_object('username',p.username,'name',p.display_name,
      'title',p.position_title,'issued',p.initial_password_hash is not null,'activated',not m.must_change_password)
      order by p.username)
      from engineering_access.leadership_profiles p join engineering_access.members m using(user_id)
      where m.role in ('engineering_viewer','executive_viewer')),'[]'::jsonb);
  end if;
  select p.* into profile from engineering_access.leadership_profiles p
    join engineering_access.members m using(user_id)
    where p.username=p_username and m.role in ('engineering_viewer','executive_viewer') and m.must_change_password
    for update of p;
  if not found or profile.initial_password_hash is not null then
    raise exception 'رمز اولیه قبلاً صادر شده یا حساب فعال شده است.' using errcode='22023';
  end if;
  secret:='Ig!'||encode(extensions.gen_random_bytes(20),'hex');
  hashed:=extensions.crypt(secret,extensions.gen_salt('bf'));
  update auth.users set encrypted_password=hashed,updated_at=now() where id=profile.user_id;
  update engineering_access.leadership_profiles set initial_password_hash=hashed where user_id=profile.user_id;
  return jsonb_build_object('password',secret);
end;
$$;

create function public.kpi_finish_leadership_password(p_password text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare initial_hash text; current_hash text;
begin
  select p.initial_password_hash,u.encrypted_password into initial_hash,current_hash
    from engineering_access.leadership_profiles p join engineering_access.members m using(user_id)
    join auth.users u on u.id=p.user_id
    where p.user_id=auth.uid() and m.must_change_password and m.role in ('engineering_viewer','executive_viewer')
    for update of m;
  if initial_hash is null or current_hash is null or length(p_password) is null
    or octet_length(p_password)>72 or length(p_password)<12
    or extensions.crypt(p_password,initial_hash)=initial_hash
    or extensions.crypt(p_password,current_hash) is distinct from current_hash then
    raise exception 'رمز جدید معتبر نیست یا با رمز اولیه تفاوت ندارد.' using errcode='22023';
  end if;
  update engineering_access.members set must_change_password=false where user_id=auth.uid();
  update engineering_access.leadership_profiles set initial_password_hash=null where user_id=auth.uid();
  return jsonb_build_object('ok',true);
end;
$$;

create function public.kpi_leadership_report(p_year integer default null,p_month integer default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare actor text:=public.kpi_access()->>'role'; result jsonb;
begin
  if coalesce(actor,'') not in ('engineering_viewer','executive_viewer') then
    raise exception 'دسترسی به این گزارش مجاز نیست.' using errcode='42501';
  end if;
  if p_year is null and p_month is null then
    return coalesce((select jsonb_agg(jsonb_build_object('year',period_year,'month',period_month)
      order by period_year desc,period_month desc)
      from (select distinct period_year,period_month from public.monthly_submissions where status='submitted') p),'[]');
  end if;
  if p_year is null or p_month is null or p_month not between 1 and 12 then
    raise exception 'دوره نامعتبر است.' using errcode='22023';
  end if;
  with final as (
    select p.id,p.department_id,p.name_en
    from public.monthly_submissions s join public.personnel p on p.id=s.employee_id
    where s.status='submitted' and (s.period_year,s.period_month)=(p_year,p_month)
  ), person_totals as (
    select f.id,f.department_id,count(l.id) activities,coalesce(sum(l.hours),0) hours,coalesce(sum(l.doc_count),0) documents
    from final f left join public.activity_logs l
      on (l.employee_id,l.period_year,l.period_month)=(f.id,p_year,p_month)
    group by f.id,f.department_id
  ), department_totals as (
    select d.name_fa as department,count(t.id) as reports,
      sum(t.activities) activities,sum(t.hours) hours,sum(t.documents) documents
    from person_totals t join public.departments d on d.id=t.department_id group by d.id,d.name_fa
  )
  select jsonb_build_object('units',coalesce((select jsonb_agg(to_jsonb(t) order by t.department) from department_totals t),'[]'))
  into result;
  if actor='engineering_viewer' then
    result:=result||jsonb_build_object('details',coalesce((
      select jsonb_agg(jsonb_build_object('name',p.name_en,'department',d.name_fa,
        'activity',concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')),'source',l.source,
        'project',pr.name_fa,'stakeholder',st.name_fa,'hours',l.hours,'documents',l.doc_count)
        order by d.name_fa,p.name_en,l.id)
      from public.activity_logs l join public.monthly_submissions s
        on (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      join public.personnel p on p.id=l.employee_id
      join public.departments d on d.id=p.department_id
      left join public.activities a on a.id=l.activity_id
      left join public.projects pr on pr.id=l.project_id left join public.stakeholders st on st.id=l.stakeholder_id
      where s.status='submitted' and (l.period_year,l.period_month)=(p_year,p_month)
    ),'[]'));
  end if;
  return result;
end;
$$;

revoke all on function public.kpi_leadership_credentials(text),public.kpi_finish_leadership_password(text),public.kpi_leadership_report(integer,integer) from public,anon;
grant execute on function public.kpi_leadership_credentials(text),public.kpi_finish_leadership_password(text),public.kpi_leadership_report(integer,integer) to authenticated;
