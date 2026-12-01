create table engineering_access.password_resets (
  user_id uuid primary key references auth.users(id) on delete cascade,
  temporary_hash text
);
alter table engineering_access.password_resets enable row level security;
revoke all on engineering_access.password_resets from public, anon, authenticated;

create function engineering_access.has_current_session(p_user_id uuid)
returns boolean language sql stable set search_path = '' as $$
  select exists (
    select 1 from auth.sessions
    where user_id=p_user_id and id=nullif(auth.jwt()->>'session_id','')::uuid
  );
$$;
revoke all on function engineering_access.has_current_session(uuid) from public, anon, authenticated;

create or replace function public.kpi_access()
returns jsonb language sql stable security definer set search_path = '' as $$
  select coalesce((
    select case
      when r.user_id is not null and not engineering_access.has_current_session(u.id) then '{}'::jsonb
      when r.temporary_hash is not null then jsonb_build_object(
        'must_change_password',true,'password_reset',true,'employee_no',p.employee_no)
      when m.role is null or (m.role in ('expert','head') and p.active is distinct from true) then '{}'::jsonb
      when m.must_change_password then jsonb_build_object(
        'must_change_password',true,'employee_no',p.employee_no,'leadership',lp.user_id is not null)
      else jsonb_build_object(
        'role',m.role,'employee_id',m.employee_id,'employee_no',p.employee_no,'department',d.name_fa,
        'department_id',d.id,'must_change_password',false,'display_name',lp.display_name,'position_title',lp.position_title)
    end
    from auth.users u
    left join engineering_access.members m on m.user_id=u.id
    left join engineering_access.password_resets r on r.user_id=u.id
    left join engineering_access.leadership_profiles lp on lp.user_id=u.id
    left join public.personnel p on p.id=m.employee_id
    left join public.departments d on d.id=p.department_id
    where u.id=auth.uid() and u.deleted_at is null
  ), '{}'::jsonb);
$$;

create function public.kpi_reset_account_password(p_user_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  temporary_password text;
  hashed text;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin'
    or not engineering_access.has_current_session(auth.uid()) then
    raise exception 'بازنشانی رمز فقط برای ادمین با نشست معتبر مجاز است.' using errcode='42501';
  end if;

  perform 1 from auth.users u
  where u.id=p_user_id and u.deleted_at is null and not coalesce(u.is_sso_user,false)
    and not coalesce(u.is_anonymous,false) and nullif(u.email,'') is not null
  for update;
  if not found then
    raise exception 'حساب قابل ورود با رمز عبور پیدا نشد.' using errcode='22023';
  end if;

  temporary_password:='Ig!9a-'||encode(extensions.gen_random_bytes(20),'hex');
  hashed:=extensions.crypt(temporary_password,extensions.gen_salt('bf'));

  insert into engineering_access.password_resets(user_id,temporary_hash) values(p_user_id,hashed)
  on conflict(user_id) do update set temporary_hash=excluded.temporary_hash;

  update auth.users set encrypted_password=hashed,updated_at=now(),recovery_token=''
  where id=p_user_id;
  delete from auth.one_time_tokens where user_id=p_user_id and token_type='recovery_token';
  delete from auth.sessions where user_id=p_user_id;

  return jsonb_build_object('password',temporary_password);
end;
$$;

create function public.kpi_finish_password_reset(p_password text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  target uuid:=auth.uid();
  initial_hash text;
begin
  if p_password is null or length(p_password)<12 or octet_length(p_password)>72 then
    raise exception 'رمز جدید باید حداقل ۱۲ کاراکتر و حداکثر ۷۲ بایت باشد.' using errcode='22023';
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
$$;
revoke all on function public.kpi_reset_account_password(uuid), public.kpi_finish_password_reset(text) from public, anon, authenticated;
grant execute on function public.kpi_reset_account_password(uuid), public.kpi_finish_password_reset(text) to authenticated;

create or replace function public.kpi_accounts()
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare result jsonb;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'مشاهدهٔ حساب‌ها فقط برای ادمین مجاز است.' using errcode='42501';
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
    'user_id',u.id,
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
$$;
