create table engineering_access.document_project_types (
  code text primary key, label text not null, sort_order smallint not null unique
);
insert into engineering_access.document_project_types values
  ('pipeline_pressure_control','خط لوله و کنترل فشار',1),
  ('metering','میترینگ',2), ('compression','تقویت فشار',3), ('refinery','پالایشگاه',4);

create table engineering_access.review_document_types (
  code text primary key, label text not null, sort_order smallint not null unique
);
insert into engineering_access.review_document_types values
  ('design_criteria','Design Criteria',1), ('specification','Specification',2),
  ('calculation','Calculation',3), ('diagram','Diagram',4),
  ('datasheet','Datasheet',5), ('mto','MTO',6);

create table engineering_access.document_review_matrix (
  project_type_code text not null references engineering_access.document_project_types(code),
  document_type_code text not null references engineering_access.review_document_types(code),
  value_score smallint check(value_score between 1 and 10),
  effort_score smallint check(effort_score between 1 and 10),
  standard_hours numeric(10,2) check(standard_hours > 0 and standard_hours < 'Infinity'::numeric),
  version integer not null default 0,
  updated_at timestamptz,
  primary key(project_type_code,document_type_code),
  check(num_nonnulls(value_score,effort_score,standard_hours) in (0,3))
);
insert into engineering_access.document_review_matrix (project_type_code,document_type_code)
select p.code,d.code from engineering_access.document_project_types p cross join engineering_access.review_document_types d;
revoke all on engineering_access.document_project_types, engineering_access.review_document_types,
  engineering_access.document_review_matrix from public, anon, authenticated;

alter table public.projects add column document_project_type text references engineering_access.document_project_types(code);
alter table public.activity_logs
  add column document_type_code text references engineering_access.review_document_types(code),
  add column document_project_type text references engineering_access.document_project_types(code),
  add column document_value smallint check(document_value between 1 and 10),
  add column document_effort smallint check(document_effort between 1 and 10),
  add column document_standard_hours numeric(10,2),
  add column document_matrix_version integer,
  add constraint document_review_requires_quantity check(document_type_code is null or doc_count>0),
  add constraint document_review_snapshot_complete check(
    num_nonnulls(document_value,document_effort,document_standard_hours,document_matrix_version) in (0,4)
  );

create function engineering_access.snapshot_document_review_matrix() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if tg_op='UPDATE' then
    if (old.project_id,old.activity_id,old.source,old.document_type_code) is not distinct from
       (new.project_id,new.activity_id,new.source,new.document_type_code) then
      new.document_project_type:=old.document_project_type;
      new.document_value:=old.document_value;
      new.document_effort:=old.document_effort;
      new.document_standard_hours:=old.document_standard_hours;
      new.document_matrix_version:=old.document_matrix_version;
      return new;
    end if;
  end if;
  new.document_project_type:=null;
  new.document_value:=null;
  new.document_effort:=null;
  new.document_standard_hours:=null;
  new.document_matrix_version:=null;
  if new.source::text is distinct from 'inquiry' or not exists(
    select 1 from public.activities a where a.id=new.activity_id
      and a.general_fa='استعلام مهندسی' and btrim(a.specific_title)='استعلام فنی'
  ) then
    new.document_type_code:=null;
  end if;
  if new.document_type_code is null then return new; end if;
  if new.doc_count is null or new.doc_count<=0 then
    raise exception 'برای مدرک مهندسی تعداد مدرک باید بیشتر از صفر باشد.' using errcode='22023';
  end if;
  select p.document_project_type into new.document_project_type from public.projects p where p.id=new.project_id;
  select m.value_score,m.effort_score,m.standard_hours,m.version
    into new.document_value,new.document_effort,new.document_standard_hours,new.document_matrix_version
  from engineering_access.document_review_matrix m
  where m.project_type_code=new.document_project_type and m.document_type_code=new.document_type_code
    and m.version>0;
  return new;
end $$;
revoke all on function engineering_access.snapshot_document_review_matrix() from public, anon, authenticated;
create trigger snapshot_document_review_matrix before insert or update on public.activity_logs
for each row execute function engineering_access.snapshot_document_review_matrix();

create function public.kpi_document_review_matrix() returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare actor jsonb:=public.kpi_access();
begin
  if (actor->>'role') is distinct from 'engineering_viewer'
    and not engineering_access.has_report_permission(actor,'own_entry') then
    raise exception 'دسترسی به ماتریس مدارک مجاز نیست.' using errcode='42501';
  end if;
  return jsonb_build_object(
    'project_types',(select jsonb_agg(jsonb_build_object('code',p.code,'label',p.label) order by p.sort_order) from engineering_access.document_project_types p),
    'document_types',(select jsonb_agg(jsonb_build_object('code',d.code,'label',d.label) order by d.sort_order) from engineering_access.review_document_types d),
    'rules',(select jsonb_agg(to_jsonb(m) order by p.sort_order,d.sort_order) from engineering_access.document_review_matrix m
      join engineering_access.document_project_types p on p.code=m.project_type_code
      join engineering_access.review_document_types d on d.code=m.document_type_code),
    'projects',(select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name_fa,'contract_no',p.contract_no,'type',p.document_project_type) order by p.name_fa,p.id),'[]'::jsonb)
      from public.projects p where p.active)
  );
end $$;

create function public.kpi_save_document_review_rule(
  p_project_type text,p_document_type text,p_value integer,p_effort integer,p_hours numeric,p_version integer
) returns jsonb language plpgsql security definer set search_path='' as $$
declare result engineering_access.document_review_matrix;
begin
  if (public.kpi_access()->>'role') is distinct from 'engineering_viewer' then
    raise exception 'ویرایش ماتریس فقط برای معاون مدیر در امور مهندسی مجاز است.' using errcode='42501';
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
end $$;

create function public.kpi_set_document_project_type(p_project integer,p_type text,p_previous_type text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare result text;
begin
  if (public.kpi_access()->>'role') is distinct from 'engineering_viewer' then
    raise exception 'تعیین نوع پروژه فقط برای معاون مدیر در امور مهندسی مجاز است.' using errcode='42501';
  end if;
  if p_type is not null and not exists(select 1 from engineering_access.document_project_types where code=p_type) then
    raise exception 'نوع پروژه معتبر نیست.' using errcode='22023';
  end if;
  update public.projects set document_project_type=p_type
  where id=p_project and active and document_project_type is not distinct from p_previous_type
  returning document_project_type into result;
  if not found then raise exception 'پروژه پیدا نشد یا تغییر کرده است. فهرست را تازه کنید.' using errcode='40001'; end if;
  return jsonb_build_object('type',result);
end $$;

revoke execute on function public.kpi_document_review_matrix(),
  public.kpi_save_document_review_rule(text,text,integer,integer,numeric,integer),
  public.kpi_set_document_project_type(integer,text,text) from public, anon;
grant execute on function public.kpi_document_review_matrix(),
  public.kpi_save_document_review_rule(text,text,integer,integer,numeric,integer),
  public.kpi_set_document_project_type(integer,text,text) to authenticated;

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
delete from engineering_access.activity_review_decisions d using public.activity_logs l
where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month);
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null,rejection_reason=null where employee_id=eid and period_year=p_year and period_month=p_month; return jsonb_build_object('status','draft'); end if;
if p_action='submit' then
if st in ('submitted','pending_review') then
  raise exception 'این گزارش قبلاً ارسال یا ثبت نهایی شده است.' using errcode='22023';
end if;
if exists(select 1 from engineering_access.hour_exception_requests r
  where (employee_id,period_year,period_month)=(eid,p_year,p_month) and state='pending') then
  raise exception 'پیش از ارسال گزارش، درخواست‌های استثنای نفرساعت این دوره باید تعیین تکلیف شوند.' using errcode='22023';
end if;
if not exists(select 1 from public.activity_logs where employee_id=eid and period_year=p_year and period_month=p_month) then raise exception 'ابتدا حداقل یک فعالیت ثبت کنید.' using errcode='22023'; end if;
if exists(select 1 from engineering_access.activity_review_decisions d join public.activity_logs l on l.id=d.activity_log_id
  where (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and d.decision='rejected'
    and l.updated_at is not distinct from d.reviewed_updated_at) then
  raise exception 'پیش از ارسال دوباره، همهٔ ردیف‌های ردشده را اصلاح کنید یا در صورت ثبت اشتباه حذف کنید.' using errcode='22023';
end if;
delete from engineering_access.activity_review_decisions d using public.activity_logs l
where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month) and d.decision='rejected';
if ((r='head' and (access->>'employee_id')::integer=eid) or
      (r='admin' and exists(select 1 from engineering_access.members m where m.employee_id=eid and m.role='head'))) then
  update public.monthly_submissions set status='submitted',submitted_at=clock_timestamp(),approved_by=auth.uid(),review_requested_at=null,rejection_reason=null
  where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','submitted');
end if;
update public.monthly_submissions set status='pending_review',submitted_at=null,approved_by=null,review_requested_at=clock_timestamp(),rejection_reason=null
where (employee_id,period_year,period_month)=(eid,p_year,p_month);
return jsonb_build_object('status','pending_review');
end if;
perform engineering_access.assert_report_edit_deadline(access,eid,p_year,p_month);
-- Review RPCs lock the same submission row before checking its review timestamp.
-- A failed edit rolls back these changes along with the rest of the RPC.
delete from engineering_access.activity_review_decisions d using public.activity_logs l
where d.activity_log_id=l.id and (l.employee_id,l.period_year,l.period_month)=(eid,p_year,p_month)
  and (st in ('submitted','pending_review') or l.id=p_id);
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
 insert into public.activity_logs(period_year,period_month,employee_id,source,activity_id,stakeholder_id,project_id,hours,doc_count,letter_number,no_letter_number,letter_date,notes,quality_reason,document_type_code) values (p_year,p_month,eid,entry.source,entry.activity_id,entry.stakeholder_id,entry.project_id,entry.hours,entry.doc_count,entry.letter_number,entry.no_letter_number,entry.letter_date,entry.notes,entry.quality_reason,entry.document_type_code) returning id into rid;
 else
 update public.activity_logs set source=entry.source,activity_id=entry.activity_id,stakeholder_id=entry.stakeholder_id,project_id=entry.project_id,hours=entry.hours,doc_count=entry.doc_count,letter_number=entry.letter_number,no_letter_number=entry.no_letter_number,letter_date=entry.letter_date,notes=entry.notes,quality_reason=entry.quality_reason,document_type_code=case when p_entry ? 'document_type_code' then entry.document_type_code else document_type_code end,updated_at=clock_timestamp() where id=p_id and employee_id=eid and period_year=p_year and period_month=p_month returning id into rid;
 end if;
end if;
if rid is null then raise exception 'این ردیف در گزارش انتخاب‌شده یافت نشد.' using errcode='42501'; end if;
if st='pending_review' and exists (
  select 1 from public.activity_logs where (employee_id,period_year,period_month)=(eid,p_year,p_month)
) then
  update public.monthly_submissions
  set review_requested_at=greatest(clock_timestamp(),review_requested_at+interval '1 microsecond')
  where (employee_id,period_year,period_month)=(eid,p_year,p_month);
  return jsonb_build_object('status','pending_review','previous_status',st,'id',rid);
end if;
update public.monthly_submissions set status='draft',submitted_at=null,approved_by=null,review_requested_at=null
where (employee_id,period_year,period_month)=(eid,p_year,p_month);
return jsonb_build_object('status','draft','previous_status',st,'id',rid);
end $function$;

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
'logs',coalesce((select jsonb_agg(jsonb_build_object('id',l.id,'employee',jsonb_build_object('id',eid),'period_year',l.period_year,'period_month',l.period_month,'hours',l.hours,'doc_count',l.doc_count,'source',l.source,'activity_id',l.activity_id,'stakeholder_id',l.stakeholder_id,'project_id',l.project_id,'letter_number',l.letter_number,'no_letter_number',l.no_letter_number,'letter_date',l.letter_date,'notes',l.notes,'document_type_code',l.document_type_code,'document_project_type',l.document_project_type,'document_value',l.document_value,'document_effort',l.document_effort,'document_standard_hours',l.document_standard_hours,'document_matrix_version',l.document_matrix_version,'activity',jsonb_build_object('general_fa',a.general_fa,'specific_title',a.specific_title),'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by l.id) from public.activity_logs l join public.activities a on a.id=l.activity_id left join public.stakeholders t on t.id=l.stakeholder_id where l.employee_id=eid),'[]'::jsonb),
'submissions',coalesce((select jsonb_agg(jsonb_build_object('employee_id',s.employee_id,'period_year',s.period_year,'period_month',s.period_month,'status',s.status,'rejection_reason',s.rejection_reason)) from public.monthly_submissions s where s.employee_id=eid),'[]'::jsonb)) into result from public.personnel p join public.departments d on d.id=p.department_id where p.id=eid;
return result;
end $function$;

CREATE OR REPLACE FUNCTION public.kpi_scoped_report(p_year integer DEFAULT NULL::integer, p_month integer DEFAULT NULL::integer, p_department integer DEFAULT NULL::integer, p_employee integer DEFAULT NULL::integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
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
        where (s.status='submitted' or (actor_role='management' and permissions ? 'organization' and s.status='pending_review'))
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
      coalesce(l.document_effort,e.effort_score,a.effort_score,0) as effort,
      coalesce(l.document_value,a.value_score,0) as value
    from finalized f join public.activity_logs l on l.employee_id=f.employee_id
    left join public.activities a on a.id=l.activity_id
    left join engineering_access.department_activity_effort e on e.department_id=f.department_id and e.activity_id=a.id
    where (l.period_year,l.period_month)=(p_year,p_month)
  ), pending as (
    select s.employee_id from public.monthly_submissions s join staff p on p.id=s.employee_id
    where actor_role='management' and permissions ? 'organization'
      and (s.period_year,s.period_month,s.status)=(p_year,p_month,'pending_review')
      and (p_employee is null or s.employee_id=p_employee)
  ), trend as (
    select period.ym, (
      select sum(l.hours) from public.monthly_submissions s
      join staff p on p.id=s.employee_id
      left join public.activity_logs l on (l.employee_id,l.period_year,l.period_month)=(s.employee_id,s.period_year,s.period_month)
      where s.status='submitted' and s.period_year=period.ym/12 and s.period_month=period.ym%12+1
        and (p_employee is null or s.employee_id=p_employee)
    ) hours
    from generate_series(p_year*12+p_month-6,p_year*12+p_month-1) period(ym)
    where actor_role='management' and permissions ? 'organization'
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
        'effort',coalesce(sum(effort),0),'value',coalesce(sum(value),0),
        'document_standard_hours',sum(document_standard_hours*doc_count),
        'document_actual_hours',sum(hours) filter(where document_standard_hours is not null)
      ) from entries) end,
    'management_summary',case when actor_role='management' and permissions ? 'organization' then
      jsonb_build_object(
        'eligible',(select count(*) from staff p
          where (p_employee is null or p.id=p_employee)
            and (p.active or exists(select 1 from finalized f where f.employee_id=p.id))),
        'pending_reports',(select count(*) from pending),
        'pending_hours',(select coalesce(sum(l.hours),0) from pending p
          join public.activity_logs l on l.employee_id=p.employee_id
          where (l.period_year,l.period_month)=(p_year,p_month)),
        'trend',(select jsonb_agg(jsonb_build_object('year',ym/12,'month',ym%12+1,'hours',hours)
          order by ym) from trend)
      ) end,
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
$function$;
