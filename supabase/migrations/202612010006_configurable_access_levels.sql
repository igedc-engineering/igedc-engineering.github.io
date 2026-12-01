create table engineering_access.role_permissions (
  role text primary key check (role in ('expert','head','engineering_viewer','management','executive_viewer')),
  permissions text[] not null,
  version integer not null default 1
);
alter table engineering_access.role_permissions enable row level security;
revoke all on engineering_access.role_permissions from public, anon, authenticated;

insert into engineering_access.role_permissions(role,permissions) values
  ('expert',array['own_entry']),
  ('head',array['own_entry','people','review']),
  ('engineering_viewer',array['organization','units','people','stakeholders','activities','projects','sources']),
  ('management',array['organization','units','stakeholders','activities','projects','sources']),
  ('executive_viewer',array['organization','stakeholders','activities','projects','sources']);

-- The engineering manager previously shared the same role as the deputy.
update engineering_access.members m set role='management'
from engineering_access.leadership_profiles p
where m.user_id=p.user_id and m.role='engineering_viewer'
  and p.position_title like '%مدیر%مهندسی%' and p.position_title not like '%معاون%';

alter table public.monthly_submissions add column rejection_reason text;

create function engineering_access.has_report_permission(p_actor jsonb,p_permission text)
returns boolean language sql immutable set search_path = '' as $$
  select coalesce(p_actor->>'role'='admin' or (p_actor->'permissions') ? p_permission,false);
$$;
revoke all on function engineering_access.has_report_permission(jsonb,text) from public, anon, authenticated;

create function public.kpi_role_permissions()
returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'تنظیم سطح دسترسی فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  return (select jsonb_object_agg(role,jsonb_build_object('permissions',permissions,'version',version))
    from engineering_access.role_permissions);
end;
$$;

create function public.kpi_save_role_permissions(p_role text,p_permissions text[],p_version integer)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  allowed constant text[]:=array['own_entry','review','organization','units','people','stakeholders','activities','projects','sources'];
  normalized text[];
  new_version integer;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then
    raise exception 'تنظیم سطح دسترسی فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  if p_permissions is null or array_position(p_permissions,null) is not null or not p_permissions <@ allowed
    or ('review'=any(p_permissions) and p_role is distinct from 'head') then
    raise exception 'مجوز انتخاب‌شده برای این سطح معتبر نیست.' using errcode='22023';
  end if;
  select coalesce(array_agg(distinct permission order by permission),'{}') into normalized from unnest(p_permissions) permission;
  update engineering_access.role_permissions
  set permissions=normalized,version=version+1
  where role=p_role and version=p_version returning version into new_version;
  if not found then raise exception 'تنظیمات تغییر کرده است. فهرست مجوزها را دوباره بارگذاری کنید.' using errcode='40001'; end if;
  return jsonb_build_object('permissions',normalized,'version',new_version);
end;
$$;

create function public.kpi_reject_monthly_report(p_year integer,p_month integer,p_employee integer,
  p_requested_at timestamptz,p_reason text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  reason text:=nullif(btrim(p_reason),'');
begin
  if not engineering_access.can_review_monthly_report(actor,p_employee) then
    raise exception 'دسترسی به بررسی این گزارش مجاز نیست.' using errcode='42501';
  end if;
  if reason is null or length(reason)>1000 then
    raise exception 'دلیل رد گزارش را حداکثر در ۱۰۰۰ کاراکتر بنویسید.' using errcode='22023';
  end if;
  update public.monthly_submissions
  set status='draft',review_requested_at=null,submitted_at=null,approved_by=null,rejection_reason=reason
  where employee_id=p_employee and period_year=p_year and period_month=p_month
    and status='pending_review' and review_requested_at=p_requested_at;
  if not found then
    raise exception 'گزارش دیگر در انتظار بررسی نیست. فهرست را به‌روزرسانی کنید.' using errcode='22023';
  end if;
  return jsonb_build_object('status','draft');
end;
$$;

revoke all on function public.kpi_role_permissions(),public.kpi_save_role_permissions(text,text[],integer),
  public.kpi_reject_monthly_report(integer,integer,integer,timestamptz,text) from public,anon,authenticated;
grant execute on function public.kpi_role_permissions(),public.kpi_save_role_permissions(text,text[],integer),
  public.kpi_reject_monthly_report(integer,integer,integer,timestamptz,text) to authenticated;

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
        'role',m.role,'permissions',coalesce(to_jsonb(rp.permissions),'[]'::jsonb),'employee_id',m.employee_id,'employee_no',p.employee_no,'department',d.name_fa,
        'department_id',d.id,'must_change_password',false,'display_name',lp.display_name,'position_title',lp.position_title)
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

CREATE OR REPLACE FUNCTION public.kpi_expert_form()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb:=public.kpi_access(); eid integer; result jsonb;
begin
eid:=(actor->>'employee_id')::integer;
if eid is null or not engineering_access.has_report_permission(actor,'own_entry') then raise exception 'دسترسی به فرم کارشناس مجاز نیست.' using errcode='42501'; end if;
select jsonb_build_object(
'personnel',jsonb_build_array(jsonb_build_object('id',p.id,'employee_no',p.employee_no,'name_en',p.name_en,'active',p.active,'department',jsonb_build_object('name_fa',d.name_fa))),
'activities',coalesce((select jsonb_agg(jsonb_build_object('id',a.id,'general_fa',a.general_fa,'specific_title',a.specific_title,'avg_hours_doc',a.avg_hours_doc,'effort_score',coalesce(e.effort_score,a.effort_score),'value_score',a.value_score) order by a.general_fa,a.id) from public.activities a left join engineering_access.department_activity_effort e on e.activity_id=a.id and e.department_id=p.department_id where a.active),'[]'::jsonb),
'stakeholders',coalesce((select jsonb_agg(jsonb_build_object('id',t.id,'name_fa',t.name_fa) order by t.name_fa) from public.stakeholders t where t.active),'[]'::jsonb),
'projects',coalesce((select jsonb_agg(jsonb_build_object('id',r.id,'name_fa',r.name_fa) order by r.name_fa) from public.projects r where r.active),'[]'::jsonb),
'logs',coalesce((select jsonb_agg(jsonb_build_object('id',l.id,'employee',jsonb_build_object('id',eid),'period_year',l.period_year,'period_month',l.period_month,'hours',l.hours,'doc_count',l.doc_count,'source',l.source,'activity_id',l.activity_id,'stakeholder_id',l.stakeholder_id,'project_id',l.project_id,'letter_number',l.letter_number,'no_letter_number',l.no_letter_number,'letter_date',l.letter_date,'notes',l.notes,'activity',jsonb_build_object('general_fa',a.general_fa,'specific_title',a.specific_title),'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by l.id) from public.activity_logs l join public.activities a on a.id=l.activity_id left join public.stakeholders t on t.id=l.stakeholder_id where l.employee_id=eid),'[]'::jsonb),
'submissions',coalesce((select jsonb_agg(jsonb_build_object('employee_id',s.employee_id,'period_year',s.period_year,'period_month',s.period_month,'status',s.status,'rejection_reason',s.rejection_reason)) from public.monthly_submissions s where s.employee_id=eid),'[]'::jsonb)) into result from public.personnel p join public.departments d on d.id=p.department_id where p.id=eid;
return result;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_report_action(p_action text, p_year integer, p_month integer, p_employee integer DEFAULT NULL::integer, p_id bigint DEFAULT NULL::bigint, p_entry jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare access jsonb:=public.kpi_access(); r text:=access->>'role'; eid integer; st text; entry public.activity_logs; rid bigint;
begin
if not engineering_access.has_report_permission(access,'own_entry') then raise exception 'دسترسی به فرم مجاز نیست.' using errcode='42501'; end if;
eid:=case when r='admin' then p_employee else (access->>'employee_id')::integer end;
if eid is null or (p_employee is not null and p_employee<>eid) or (p_action='reopen' and r<>'admin') then raise exception 'این عملیات مجاز نیست.' using errcode='42501'; end if;
if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 or p_action is null or p_action not in ('save','delete','submit','reopen') then raise exception 'دوره یا عملیات نامعتبر است.' using errcode='22023'; end if;
insert into public.monthly_submissions(employee_id,period_year,period_month,status) values (eid,p_year,p_month,'draft') on conflict(employee_id,period_year,period_month) do nothing;
select s.status into st from public.monthly_submissions s where s.employee_id=eid and s.period_year=p_year and s.period_month=p_month for update;
if p_action='reopen' then
if st not in ('submitted','pending_review') then raise exception 'فقط گزارش ارسال‌شده قابل بازگشایی است.' using errcode='22023'; end if;
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','draft'); end if;
if st in ('submitted','pending_review') then raise exception 'گزارش قفل است. برای بازگشایی با ادمین تماس بگیرید.' using errcode='42501'; end if;
if p_action='submit' then
if not exists(select 1 from public.activity_logs where employee_id=eid and period_year=p_year and period_month=p_month) then raise exception 'ابتدا حداقل یک فعالیت ثبت کنید.' using errcode='22023'; end if;
update public.monthly_submissions set status='pending_review',submitted_at=null,approved_by=null,review_requested_at=clock_timestamp(),rejection_reason=null where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','pending_review'); end if;
if p_action='delete' then
 delete from public.activity_logs where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
else
 entry:=jsonb_populate_record(null::public.activity_logs,p_entry);
 entry.letter_number:=nullif(regexp_replace(entry.letter_number,'^[[:space:]]+|[[:space:]]+$','','g'),'');
 entry.no_letter_number:=coalesce(entry.no_letter_number,false);
 if entry.letter_number is null and not entry.no_letter_number then
   raise exception 'شماره نامه را وارد کنید یا گزینهٔ «فاقد شماره نامه» را تیک بزنید.' using errcode='22023';
 end if;
 if entry.letter_number is not null and entry.no_letter_number then
   raise exception 'شماره نامه و گزینهٔ «فاقد شماره نامه» را هم‌زمان ثبت نکنید.' using errcode='22023';
 end if;
 if entry.activity_id is null or entry.source is null or entry.hours is null or entry.doc_count is null or (entry.hours=0 and entry.doc_count=0) or length(entry.notes)>4000 then raise exception 'اطلاعات فعالیت را بررسی کنید.' using errcode='22023'; end if;
 if p_id is null then
 insert into public.activity_logs(period_year,period_month,employee_id,source,activity_id,stakeholder_id,project_id,hours,doc_count,letter_number,no_letter_number,letter_date,notes,quality_reason) values (p_year,p_month,eid,entry.source,entry.activity_id,entry.stakeholder_id,entry.project_id,entry.hours,entry.doc_count,entry.letter_number,entry.no_letter_number,entry.letter_date,entry.notes,entry.quality_reason) returning id into rid;
 else
 update public.activity_logs set source=entry.source,activity_id=entry.activity_id,stakeholder_id=entry.stakeholder_id,project_id=entry.project_id,hours=entry.hours,doc_count=entry.doc_count,letter_number=entry.letter_number,no_letter_number=entry.no_letter_number,letter_date=entry.letter_date,notes=entry.notes,quality_reason=entry.quality_reason,updated_at=now() where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
 end if;
end if;
if rid is null then raise exception 'این ردیف در گزارش انتخاب‌شده یافت نشد.' using errcode='42501'; end if;
update public.monthly_submissions set status='draft',submitted_at=null where employee_id=eid and period_year=p_year and period_month=p_month;
return jsonb_build_object('status','draft','id',rid);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_review_activity(p_year integer, p_month integer, p_employee integer, p_id bigint, p_entry jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare x jsonb:=public.kpi_access(); e public.activity_logs;
begin
 if not engineering_access.has_report_permission(x,'own_entry') or (x->>'role' is distinct from 'admin' and (x->>'employee_id' is null or p_employee is distinct from (x->>'employee_id')::integer)) then raise exception 'کنترل این گزارش برای شما مجاز نیست.' using errcode='42501'; end if;
 e:=jsonb_populate_record(null::public.activity_logs,p_entry);e.employee_id:=p_employee;e.period_year:=p_year;e.period_month:=p_month;
 return engineering_access.inspect_entry(e,p_id);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_report_deadline(p_year integer, p_month integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  cutoff timestamptz;
  actor jsonb := public.kpi_access();
begin
  if not engineering_access.has_report_permission(actor,'own_entry') then
    raise exception 'دسترسی به مهلت گزارش مجاز نیست.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;
  select deadline_at into cutoff
    from engineering_access.report_deadlines where period_year=p_year and period_month=p_month;
  return jsonb_build_object('deadline_at',cutoff,'server_now',clock_timestamp(),
    'override_open',exists(select 1 from public.monthly_submissions s
      where (s.employee_id,s.period_year,s.period_month)=((actor->>'employee_id')::integer,p_year,p_month)
        and s.status='draft' and s.rejection_reason is not null) or exists(select 1 from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=((actor->>'employee_id')::integer,p_year,p_month)),
    'tehran_local',to_char(cutoff at time zone 'Asia/Tehran','YYYY-MM-DD"T"HH24:MI'));
end;
$function$;

CREATE OR REPLACE FUNCTION engineering_access.enforce_report_deadline()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  cutoff timestamptz;
  actor jsonb := public.kpi_access();
begin
  if tg_op = 'UPDATE' and old.status = new.status then return new; end if;
  if new.status = 'submitted' and auth.uid() is not null then
    if tg_op <> 'UPDATE' or old.status <> 'pending_review'
      or new.approved_by is distinct from auth.uid()
      or not engineering_access.can_review_monthly_report(actor,new.employee_id) then
      raise exception 'ثبت نهایی به تأیید رئیس همان واحد یا ادمین نیاز دارد.' using errcode='42501';
    end if;
  end if;
  if new.status = 'pending_review' then
    perform pg_advisory_xact_lock(192780, new.period_year*100+new.period_month);
    select deadline_at into cutoff from engineering_access.report_deadlines
      where period_year=new.period_year and period_month=new.period_month;
    if actor->>'role' is distinct from 'admin' and cutoff is not null and clock_timestamp() >= cutoff
      and not (tg_op='UPDATE' and old.status='draft' and old.rejection_reason is not null) and not exists (
      select 1 from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(new.employee_id,new.period_year,new.period_month)
    ) then
      raise exception 'مهلت ارسال گزارش برای بررسی به پایان رسیده است.' using errcode='22023';
    end if;
    delete from engineering_access.report_deadline_overrides o
      where (o.employee_id,o.period_year,o.period_month)=(new.employee_id,new.period_year,new.period_month);
  end if;
  return new;
end;
$function$;

CREATE OR REPLACE FUNCTION engineering_access.can_review_monthly_report(p_actor jsonb, p_employee integer)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  select exists (
    select 1 from public.personnel p where p.id=p_employee and p.active
      and (p_actor->>'role'='admin' or (
        p_actor->>'role'='head' and engineering_access.has_report_permission(p_actor,'review')
        and p.department_id=(p_actor->>'department_id')::integer
        and p.id is distinct from (p_actor->>'employee_id')::integer
        and not exists(select 1 from engineering_access.members m where m.employee_id=p.id and m.role='head')))
  );
$function$;

CREATE OR REPLACE FUNCTION public.kpi_head_report_queue(p_year integer, p_month integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb := public.kpi_access();
begin
  if not engineering_access.has_report_permission(actor,'review') then
    raise exception 'دسترسی به فهرست بررسی مجاز نیست.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'employee_id', p.id, 'name', p.name_en, 'employee_no', p.employee_no,
      'requested_at', s.review_requested_at, 'department', d.name_fa,
      'activities', coalesce((
        select jsonb_agg(jsonb_build_object(
          'activity', concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')),
          'source', l.source, 'hours', l.hours, 'count', l.doc_count, 'notes', l.notes,
          'project', project.name_fa, 'stakeholder', stakeholder.name_fa,
          'letter_number',l.letter_number,'no_letter_number',l.no_letter_number,'letter_date', l.letter_date, 'quality_reason', l.quality_reason
        ) order by l.id)
        from public.activity_logs l join public.activities a on a.id = l.activity_id
        left join public.projects project on project.id = l.project_id
        left join public.stakeholders stakeholder on stakeholder.id = l.stakeholder_id
        where (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      ),'[]'::jsonb)
    ) order by p.name_en,p.id)
    from public.monthly_submissions s join public.personnel p on p.id = s.employee_id
    join public.departments d on d.id=p.department_id
    where s.period_year = p_year and s.period_month = p_month and s.status = 'pending_review'
      and engineering_access.can_review_monthly_report(actor,p.id)
  ),'[]'::jsonb);
end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_set_role(p_email text, p_role text, p_employee_no text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare target uuid; eid integer; ident text:=lower(btrim(p_email));
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'فقط ادمین مجاز به تغییر نقش است.' using errcode='42501'; end if;
  if ident ~ '^[a-z0-9]+$' then ident:=ident||'@staff.engkpi.invalid'; end if;
  select id into target from auth.users where lower(email)=ident and deleted_at is null and coalesce(is_sso_user,false)=false;
  if target is null then raise exception 'حسابی با این کد پرسنلی یا ایمیل پیدا نشد.' using errcode='22023'; end if;
  if target=auth.uid() or target='e8813830-7e04-44ae-b10b-f35e63aecaab'::uuid then raise exception 'نقش حساب خودتان یا ادمین اولیه از اینجا تغییر نمی‌کند.' using errcode='42501'; end if;
  if p_role='none' then delete from engineering_access.members where user_id=target; return jsonb_build_object('role','none'); end if;
  if p_role is null or p_role not in ('admin','management','head','expert','engineering_viewer','executive_viewer') then raise exception 'نقش نامعتبر است.' using errcode='22023'; end if;
  if p_role in ('expert','head') or nullif(btrim(p_employee_no),'') is not null then select id into eid from public.personnel where employee_no=btrim(p_employee_no) and active; if eid is null then raise exception 'کد پرسنلی فعال پیدا نشد.' using errcode='22023'; end if; end if;
  insert into engineering_access.members(user_id,role,employee_id) values(target,p_role,eid) on conflict(user_id) do update set role=excluded.role,employee_id=excluded.employee_id;
  return jsonb_build_object('role',p_role);
exception when unique_violation then raise exception 'این کد پرسنلی به حساب دیگری متصل است.' using errcode='23505';
end $function$;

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
  if p_password is null or length(p_password)<8 then raise exception 'رمز عبور باید حداقل ۸ کاراکتر باشد.' using errcode='22023'; end if;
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
    or octet_length(p_password)>72 or length(p_password)<12
    or extensions.crypt(p_password,initial_hash)=initial_hash
    or extensions.crypt(p_password,current_hash) is distinct from current_hash then
    raise exception 'رمز جدید معتبر نیست یا با رمز اولیه تفاوت ندارد.' using errcode='22023';
  end if;
  update engineering_access.members set must_change_password=false where user_id=auth.uid();
  update engineering_access.leadership_profiles set initial_password_hash=null where user_id=auth.uid();
  return jsonb_build_object('ok',true);
end;
$function$;

CREATE OR REPLACE FUNCTION public.kpi_leadership_credentials(p_username text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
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
      where m.role in ('management','engineering_viewer','executive_viewer')),'[]'::jsonb);
  end if;
  select p.* into profile from engineering_access.leadership_profiles p
    join engineering_access.members m using(user_id)
    where p.username=p_username and m.role in ('management','engineering_viewer','executive_viewer') and m.must_change_password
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
$function$;

CREATE OR REPLACE FUNCTION public.kpi_dashboard()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; depts integer[]; result jsonb;
begin
if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'دسترسی به داشبورد مجاز نیست.' using errcode='42501'; end if;
if r='head' then
  select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
  if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
  select coalesce(array_agg(d.id order by d.id),array[my_dept]) into depts from public.departments d where d.discipline_code=(select discipline_code from public.departments where id=my_dept) and d.active;
  depts:=depts||my_dept;
end if;
with buckets as (
  select l.period_year,l.period_month,l.employee_id,l.source,l.activity_id,l.stakeholder_id,sum(l.hours) hours,sum(l.doc_count) doc_count,count(*) event_count
  from public.activity_logs l left join public.monthly_submissions s using(employee_id,period_year,period_month)
  join public.personnel lp on lp.id=l.employee_id
  where coalesce(s.status,'missing') not in ('draft','pending_review') and (r<>'head' or lp.department_id=any(depts)) group by 1,2,3,4,5,6)
select jsonb_build_object(
'logs',coalesce((select jsonb_agg(jsonb_build_object('period_year',b.period_year,'period_month',b.period_month,'hours',b.hours,'doc_count',b.doc_count,'event_count',b.event_count,'source',b.source,'activity_id',b.activity_id,'employee',jsonb_build_object('id',p.id,'department',jsonb_build_object('id',d.id,'name_fa',d.name_fa)), 'activity',jsonb_build_object('id',a.id,'general_fa',a.general_fa,'specific_title',a.specific_title,'effort_score',coalesce((select e.effort_score from engineering_access.department_activity_effort e where e.department_id=p.department_id and e.activity_id=b.activity_id),a.effort_score),'value_score',a.value_score),'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by b.period_year,b.period_month) from buckets b join public.personnel p on p.id=b.employee_id join public.departments d on d.id=p.department_id join public.activities a on a.id=b.activity_id left join public.stakeholders t on t.id=b.stakeholder_id),'[]'::jsonb),
'personnel',coalesce((select jsonb_agg(jsonb_build_object('id',p.id,'name_en',p.name_en,'active',p.active,'department',jsonb_build_object('name_fa',d.name_fa)) order by p.id) from public.personnel p join public.departments d on d.id=p.department_id where r<>'head' or p.department_id=any(depts)),'[]'::jsonb),
'submissions',coalesce((select jsonb_agg(jsonb_build_object('employee_id',s.employee_id,'period_year',s.period_year,'period_month',s.period_month,'status',s.status) order by s.employee_id) from public.monthly_submissions s join public.personnel sp on sp.id=s.employee_id where s.status='submitted' and (r<>'head' or sp.department_id=any(depts))),'[]'::jsonb),
'scope',case when r='head' then jsonb_build_object('departments',(select jsonb_agg(d.name_fa order by d.name_fa) from public.departments d where d.id=any(depts))) else null end,
'role',r) into result;
return result;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_project_load(p_demo boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; depts integer[]; outp jsonb;
begin
 if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'مشاهدهٔ بار پروژه‌ها مجاز نیست.' using errcode='42501'; end if;
 if r='head' then
   select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
   if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
   select coalesce(array_agg(d.id order by d.id),array[my_dept]) into depts from public.departments d where d.discipline_code=(select discipline_code from public.departments where id=my_dept) and d.active;
   depts:=depts||my_dept;
 end if;
 with lines as (
   select l.period_year,l.period_month,l.employee_id,l.project_id,l.stakeholder_id,l.hours
   from public.activity_logs l
   left join public.monthly_submissions s using(employee_id,period_year,period_month)
   join public.personnel lp on lp.id=l.employee_id
   where (not coalesce(p_demo,false) or (l.period_year=1405 and l.period_month=6))
     and (r<>'head' or lp.department_id=any(depts))
     and ((r='admin' and not coalesce(p_demo,false)) or coalesce(s.status,'missing') not in ('draft','pending_review'))
   union all
   select period_year,period_month,employee_id,project_id,stakeholder_id,hours from engineering_access.demo_activity where p_demo is true
 ),totals as (select period_year,period_month,employee_id,project_id,stakeholder_id,sum(hours) hours from lines group by 1,2,3,4,5)
 select coalesce(jsonb_agg(jsonb_build_object('period_year',t.period_year,'period_month',t.period_month,'employee_id',t.employee_id,'department',d.name_fa,'project_id',t.project_id,'project',rj.name_fa,'project_code',rj.contract_no,'stakeholder_id',t.stakeholder_id,'stakeholder',s.name_fa,'hours',t.hours) order by t.period_year,t.period_month,t.employee_id,t.project_id,t.stakeholder_id),'[]'::jsonb) into outp
 from totals t join public.personnel p on p.id=t.employee_id join public.departments d on d.id=p.department_id left join public.projects rj on rj.id=t.project_id left join public.stakeholders s on s.id=t.stakeholder_id;
 return outp;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_demo_dashboard()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare official jsonb; demo_logs jsonb; demo_submissions jsonb; sep_logs jsonb; sep_submissions jsonb;
begin
 if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'دسترسی به حالت آزمایشی مجاز نیست.' using errcode='42501'; end if;
 official:=public.kpi_dashboard();
 with buckets as (select period_year,period_month,employee_id,source,activity_id,stakeholder_id,sum(hours) hours,sum(doc_count) doc_count,count(*) event_count from engineering_access.demo_activity group by 1,2,3,4,5,6)
 select coalesce(jsonb_agg(jsonb_build_object('period_year',b.period_year,'period_month',b.period_month,'hours',b.hours,'doc_count',b.doc_count,'event_count',b.event_count,'source',b.source,'is_demo',true,
 'employee',jsonb_build_object('id',p.id,'department',jsonb_build_object('name_fa',d.name_fa)),
 'activity',jsonb_build_object('general_fa',a.general_fa,'specific_title',a.specific_title,'effort_score',a.effort_score,'value_score',a.value_score),
 'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by b.period_month,b.employee_id),'[]'::jsonb) into demo_logs
 from buckets b join public.personnel p on p.id=b.employee_id join public.departments d on d.id=p.department_id join public.activities a on a.id=b.activity_id left join public.stakeholders t on t.id=b.stakeholder_id;
 select coalesce(jsonb_agg(jsonb_build_object('employee_id',employee_id,'period_year',period_year,'period_month',period_month,'status','submitted','is_demo',true)),'[]'::jsonb) into demo_submissions from (select distinct employee_id,period_year,period_month from engineering_access.demo_activity) s;
 select coalesce(jsonb_agg(x||'{"is_demo":false}'::jsonb),'[]'::jsonb) into sep_logs from jsonb_array_elements(official->'logs') x where x->>'period_year'='1405' and x->>'period_month'='6';
 select coalesce(jsonb_agg(x||'{"is_demo":false}'::jsonb),'[]'::jsonb) into sep_submissions from jsonb_array_elements(official->'submissions') x where x->>'period_year'='1405' and x->>'period_month'='6';
 return jsonb_build_object('logs',demo_logs||sep_logs,'submissions',demo_submissions||sep_submissions,'personnel',official->'personnel');
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_activity_score_list()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; result jsonb;
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'مشاهدهٔ امتیاز فعالیت‌ها مجاز نیست.' using errcode='42501'; end if;
  if r='head' then
    select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
    if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
  end if;
  select coalesce(jsonb_agg(jsonb_build_object('activity_id',a.id,'general_fa',a.general_fa,'specific_title',a.specific_title,'effort_score',coalesce(e.effort_score,a.effort_score),'value_score',a.value_score,'department_id',case when r='head' then my_dept else null end,'department',case when r='head' then d.name_fa else null end) order by a.general_fa,a.specific_title,a.id),'[]'::jsonb)
  into result from public.activities a left join engineering_access.department_activity_effort e on e.activity_id=a.id and r='head' and e.department_id=my_dept left join public.departments d on d.id=my_dept where a.active;
  return result;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_set_activity_value(p_activity_id integer, p_value_score integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r text:=coalesce(public.kpi_access()->>'role','');
begin
  if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'تنظیم Value فقط برای مدیریت مجاز است.' using errcode='42501'; end if;
  if p_value_score is null or p_value_score not between 1 and 7 then raise exception 'Value باید عدد صحیح بین ۱ تا ۷ باشد.' using errcode='22023'; end if;
  update public.activities set value_score=p_value_score where id=p_activity_id and active;
  if not found then raise exception 'نوع فعالیت فعال پیدا نشد.' using errcode='22023'; end if;
  return jsonb_build_object('activity_id',p_activity_id,'value_score',p_value_score);
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_catalog(p_kind text, p_action text DEFAULT 'list'::text, p_id integer DEFAULT NULL::integer, p_name text DEFAULT NULL::text, p_meta jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare tab text; result jsonb; rid integer; label text:=nullif(btrim(p_name),''); emp text:=nullif(btrim(p_meta->>'employee_no'),''); dep integer; st integer; contract text:=nullif(btrim(p_meta->>'contract_no'),''); r text:=coalesce(public.kpi_access()->>'role',''); my_dept integer; depts integer[]; target_dept integer;
begin
if (public.kpi_access()->>'role') is distinct from 'admin' then raise exception 'مدیریت فهرست‌ها مجاز نیست.' using errcode='42501'; end if;
if r='head' then
  select p.department_id into my_dept from public.personnel p where p.id=(public.kpi_access()->>'employee_id')::integer and p.active;
  if my_dept is null then raise exception 'دپارتمان فعال برای این حساب پیدا نشد.' using errcode='42501'; end if;
  select coalesce(array_agg(d.id order by d.id),array[my_dept]) into depts from public.departments d where d.discipline_code=(select discipline_code from public.departments where id=my_dept) and d.active;
  depts:=depts||my_dept;
end if;
tab:=case p_kind when 'personnel' then 'personnel' when 'projects' then 'projects' when 'stakeholders' then 'stakeholders' when 'departments' then 'departments' end;
if tab is null then raise exception 'فهرست نامعتبر است.' using errcode='22023'; end if;
if p_action='list' then
 if p_kind='personnel' then select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name_en,'active',p.active,'employee_no',p.employee_no,'department',d.name_fa,'department_id',p.department_id) order by p.active desc,p.name_en,p.id),'[]'::jsonb) into result from public.personnel p join public.departments d on d.id=p.department_id where r<>'head' or p.department_id=any(depts);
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
if p_action in ('archive','restore') then
 execute format('update public.%I set active=$1 where id=$2 returning id',tab) into rid using p_action='restore',p_id;
 if rid is null then raise exception 'مورد انتخاب‌شده پیدا نشد.' using errcode='22023'; end if;
elsif p_action='add' then
 if label is null or length(label)>250 or length(emp)>40 or length(contract)>100 then raise exception 'نام و طول مشخصات را بررسی کنید.' using errcode='22023'; end if;
 if p_kind='personnel' then
  dep:=(p_meta->>'department_id')::integer;
  if emp is null or not exists(select 1 from public.departments where id=dep and active) then raise exception 'کد پرسنلی و دپارتمان فعال الزامی است.' using errcode='22023'; end if;
  insert into public.personnel(employee_no,name_en,department_id,discipline_code) select emp,label,id,discipline_code from public.departments where id=dep returning id into rid;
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
-- Replaced by kpi_scoped_report; legacy endpoints return broader data.
revoke execute on function public.kpi_management_overview(),public.kpi_leadership_report(integer,integer),
  public.kpi_set_activity_effort(integer,integer) from public,anon,authenticated;

create function public.kpi_scoped_report(p_year integer default null,p_month integer default null,
  p_department integer default null,p_employee integer default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  actor_role text:=actor->>'role';
  actor_employee integer:=(actor->>'employee_id')::integer;
  actor_department integer:=(actor->>'department_id')::integer;
  permissions jsonb:=coalesce(actor->'permissions','[]'::jsonb);
  result jsonb;
begin
  if actor_role is null or not permissions ?| array['organization','units','people','projects','stakeholders','activities','sources'] then
    raise exception 'مشاهدهٔ گزارش برای این سطح مجاز نیست.' using errcode='42501';
  end if;
  if (p_department is not null and not permissions ? 'units')
    or (p_employee is not null and not permissions ? 'people') then
    raise exception 'این فیلتر برای سطح دسترسی شما فعال نیست.' using errcode='42501';
  end if;

  if p_year is null and p_month is null then
    return coalesce((select jsonb_agg(jsonb_build_object('year',period_year,'month',period_month)
       order by period_year desc,period_month desc)
      from (
        select distinct s.period_year,s.period_month
        from public.monthly_submissions s join public.personnel p on p.id=s.employee_id
        where s.status='submitted'
          and (actor_role<>'expert' or p.id=actor_employee)
          and (actor_role<>'head' or p.department_id=actor_department)
      ) periods),'[]'::jsonb);
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;

  with staff as (
    select p.id,p.name_en,p.department_id,p.active
    from public.personnel p
    where (actor_role<>'expert' or p.id=actor_employee)
      and (actor_role<>'head' or p.department_id=actor_department)
      and (p_department is null or p.department_id=p_department)
  ), finalized as (
    select s.employee_id,p.department_id from public.monthly_submissions s join staff p on p.id=s.employee_id
    where (s.period_year,s.period_month,s.status)=(p_year,p_month,'submitted')
      and (p_employee is null or s.employee_id=p_employee)
  ), entries as (
    select l.*,f.department_id,
      coalesce(e.effort_score,a.effort_score,0) as effort,
      coalesce(a.value_score,0) as value
    from finalized f join public.activity_logs l on l.employee_id=f.employee_id
    left join public.activities a on a.id=l.activity_id
    left join engineering_access.department_activity_effort e on e.department_id=f.department_id and e.activity_id=a.id
    where (l.period_year,l.period_month)=(p_year,p_month)
  ), counts as (
    select employee_id,sum(hours) hours,count(*) activities,coalesce(sum(doc_count),0) documents
    from entries group by employee_id
  ), unit_counts as (
    select d.id,d.name_fa as name,count(f.employee_id) as reports,coalesce(sum(c.hours),0) as hours,
      coalesce(sum(c.activities),0) as activities,coalesce(sum(c.documents),0) as documents
    from public.departments d
    join (select distinct department_id from staff) scope on scope.department_id=d.id
    left join finalized f on f.department_id=d.id
    left join counts c on c.employee_id=f.employee_id
    group by d.id,d.name_fa
  ), people_counts as (
    select p.id,p.name_en as name,case when permissions ? 'units' then d.name_fa end as unit,
      (f.employee_id is not null) as submitted,coalesce(c.hours,0) as hours,
      coalesce(c.activities,0) as activities,coalesce(c.documents,0) as documents
    from staff p left join public.departments d on d.id=p.department_id
    left join finalized f on f.employee_id=p.id left join counts c on c.employee_id=p.id
    where (p.active or f.employee_id is not null) and (p_employee is null or p.id=p_employee)
  ), breakdowns as (
    select dimension.kind,dimension.id,dimension.name,sum(l.hours) hours,count(*) activities,
      coalesce(sum(l.doc_count),0) documents,sum(l.effort) effort,sum(l.value) value
    from entries l
    left join public.activities a on a.id=l.activity_id
    left join public.projects pr on pr.id=l.project_id
    left join public.stakeholders s on s.id=l.stakeholder_id
    cross join lateral (values
      ('activities',a.id,concat_ws(' / ',a.general_fa,nullif(a.specific_title,''))),
      ('projects',pr.id,pr.name_fa),
      ('stakeholders',s.id,s.name_fa),
      ('sources',null,l.source)) dimension(kind,id,name)
    where permissions ? dimension.kind
    group by dimension.kind,dimension.id,dimension.name
  )
  select jsonb_strip_nulls(jsonb_build_object(
    'organization',case when permissions ? 'organization' then
      (select jsonb_build_object('reports',(select count(*) from finalized),
        'hours',coalesce(sum(hours),0),'activities',count(*),'documents',coalesce(sum(doc_count),0),
        'effort',coalesce(sum(effort),0),'value',coalesce(sum(value),0)) from entries) end,
    'units',case when permissions ? 'units' then coalesce((select jsonb_agg(to_jsonb(u) order by u.name) from unit_counts u),'[]') end,
    'people',case when permissions ? 'people' then coalesce((select jsonb_agg(to_jsonb(p) order by p.name,p.id) from people_counts p),'[]') end,
    'details',case when p_employee is not null and permissions ? 'people' then coalesce((
      select jsonb_agg(jsonb_build_object(
        'source',case when permissions ? 'sources' then l.source end,'hours',l.hours,'documents',l.doc_count,'letter_number',l.letter_number,
        'no_letter_number',l.no_letter_number,'letter_date',l.letter_date,'notes',l.notes,
        'activity',case when permissions ? 'activities' then concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')) end,
        'project',case when permissions ? 'projects' then pr.name_fa end,
        'stakeholder',case when permissions ? 'stakeholders' then s.name_fa end) order by l.id)
      from entries l left join public.activities a on a.id=l.activity_id
      left join public.projects pr on pr.id=l.project_id left join public.stakeholders s on s.id=l.stakeholder_id
    ),'[]') end
  ))||coalesce((
    select jsonb_object_agg(kind,rows) from (
      select kind,jsonb_agg(to_jsonb(b)-'kind' order by hours desc,name,id) rows from breakdowns b group by kind
    ) by_kind
  ),'{}') into result;
  return result;
end;
$$;

revoke all on function public.kpi_scoped_report(integer,integer,integer,integer) from public,anon,authenticated;
grant execute on function public.kpi_scoped_report(integer,integer,integer,integer) to authenticated;
