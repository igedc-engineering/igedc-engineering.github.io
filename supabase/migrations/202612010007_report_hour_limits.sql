create table engineering_access.hour_limits (
  singleton boolean primary key default true check (singleton),
  row_warning integer not null,
  row_limit integer not null,
  month_warning integer not null,
  month_limit integer not null,
  check (row_warning>0 and row_warning<=row_limit and month_warning>0
    and month_warning<=month_limit and row_limit<=month_limit)
);
insert into engineering_access.hour_limits values (true,40,80,180,220);

create table engineering_access.hour_exception_requests (
  id bigint generated always as identity primary key,
  employee_id integer not null references public.personnel(id),
  period_year integer not null,
  period_month integer not null,
  edit_id bigint,
  edit_updated_at timestamptz,
  activity_id integer not null,
  entry jsonb not null,
  hours numeric not null,
  month_hours numeric not null,
  state text not null default 'pending' check (state in ('pending','applying','approved','rejected','cancelled')),
  requested_by uuid not null,
  requested_at timestamptz not null default clock_timestamp(),
  decided_by uuid,
  decided_at timestamptz,
  decision_reason text
);
create index hour_exception_period on engineering_access.hour_exception_requests(employee_id,period_year,period_month,id desc);
create index hour_exception_pending on engineering_access.hour_exception_requests(id) where state='pending';
alter table engineering_access.hour_limits enable row level security;
alter table engineering_access.hour_exception_requests enable row level security;
revoke all on engineering_access.hour_limits,engineering_access.hour_exception_requests from public,anon,authenticated;

create function public.kpi_hour_limits(p_row_warning integer default null,p_row_limit integer default null,
  p_month_warning integer default null,p_month_limit integer default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  limits engineering_access.hour_limits;
begin
  if not engineering_access.has_report_permission(actor,'own_entry') then
    raise exception 'دسترسی به آستانه‌های نفرساعت مجاز نیست.' using errcode='42501';
  end if;
  if num_nonnulls(p_row_warning,p_row_limit,p_month_warning,p_month_limit)>0 then
    if (actor->>'role') is distinct from 'admin' then
      raise exception 'تغییر آستانه‌ها فقط برای ادمین مجاز است.' using errcode='42501';
    end if;
    if num_nonnulls(p_row_warning,p_row_limit,p_month_warning,p_month_limit)<>4
      or not (p_row_warning>0 and p_row_warning<=p_row_limit and p_month_warning>0
        and p_month_warning<=p_month_limit and p_row_limit<=p_month_limit) then
      raise exception 'آستانه‌ها باید مثبت باشند، هشدار از سقف بالاتر نباشد و سقف ردیف از سقف ماه بیشتر نباشد.' using errcode='22023';
    end if;
    update engineering_access.hour_limits set row_warning=p_row_warning,row_limit=p_row_limit,
      month_warning=p_month_warning,month_limit=p_month_limit
    returning * into limits;
  else
    select * into limits from engineering_access.hour_limits;
  end if;
  return to_jsonb(limits)-'singleton';
end;
$$;

create function public.kpi_hour_exceptions(p_year integer default null,p_month integer default null,p_employee integer default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare actor jsonb:=public.kpi_access();
begin
  if not engineering_access.has_report_permission(actor,'own_entry')
    or ((actor->>'role') is distinct from 'admin'
      and (p_employee is null or p_employee is distinct from (actor->>'employee_id')::integer)) then
    raise exception 'مشاهدهٔ این درخواست‌ها مجاز نیست.' using errcode='42501';
  end if;
  return coalesce((
    select jsonb_agg(to_jsonb(q) order by q.id desc)
    from (
      select r.id,r.period_year,r.period_month,r.hours,r.month_hours,r.state,r.requested_at,r.decision_reason,
        r.entry->>'quality_reason' as reason,p.name_en as employee,
        concat_ws(' / ',a.general_fa,nullif(a.specific_title,'')) as activity,
        case when actor->>'role'='admin' then r.entry->>'notes' end as notes
      from engineering_access.hour_exception_requests r
      join public.personnel p on p.id=r.employee_id left join public.activities a on a.id=r.activity_id
      where (p_employee is null or r.employee_id=p_employee)
        and ((p_year is null and p_month is null and r.state='pending')
          or (r.period_year,r.period_month)=(p_year,p_month))
    ) q
  ),'[]'::jsonb);
end;
$$;

create function public.kpi_request_hour_exception(p_year integer,p_month integer,p_employee integer,p_id bigint,p_entry jsonb)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  entry public.activity_logs;
  check_result jsonb;
  report_state text;
  existing bigint;
  edit_version timestamptz;
  reason text;
begin
  if not engineering_access.has_report_permission(actor,'own_entry') or p_employee is null
    or ((actor->>'role') is distinct from 'admin' and p_employee is distinct from (actor->>'employee_id')::integer) then
    raise exception 'ثبت این درخواست برای شما مجاز نیست.' using errcode='42501';
  end if;
  if p_year is null or p_year not between 1300 and 1500 or p_month is null or p_month not between 1 and 12 then
    raise exception 'دورهٔ گزارش نامعتبر است.' using errcode='22023';
  end if;
  entry:=jsonb_populate_record(null::public.activity_logs,p_entry);
  entry.employee_id:=p_employee;
  entry.period_year:=p_year;
  entry.period_month:=p_month;
  reason:=btrim(entry.quality_reason);
  if reason is null or length(reason) not between 5 and 1000 then
    raise exception 'دلیل درخواست را در ۵ تا ۱۰۰۰ کاراکتر بنویسید.' using errcode='22023';
  end if;
  if (nullif(regexp_replace(entry.letter_number,'^[[:space:]]+|[[:space:]]+$','','g'),'') is null)
      is distinct from coalesce(entry.no_letter_number,false)
    or entry.source is null or length(entry.notes)>4000 then
    raise exception 'منبع، شماره نامه و اطلاعات فعالیت را بررسی کنید.' using errcode='22023';
  end if;

  insert into public.monthly_submissions(employee_id,period_year,period_month,status)
  values(p_employee,p_year,p_month,'draft') on conflict(employee_id,period_year,period_month) do nothing;
  select status into report_state from public.monthly_submissions
  where (employee_id,period_year,period_month)=(p_employee,p_year,p_month) for update;
  if report_state in ('submitted','pending_review') then
    raise exception 'گزارش قفل است.' using errcode='42501';
  end if;
  perform pg_advisory_xact_lock(p_employee,p_year*100+p_month);
  check_result:=engineering_access.inspect_entry(entry,p_id);
  if jsonb_array_length(check_result->'errors')>0 then
    raise exception '%',check_result#>>'{errors,0}' using errcode='22023';
  end if;
  if not (check_result->>'exception_required')::boolean then
    raise exception 'این ردیف به استثنا نیاز ندارد. دوباره آن را ذخیره کنید.' using errcode='22023';
  end if;
  if p_id is not null then
    select updated_at into edit_version from public.activity_logs where id=p_id;
  end if;
  select id into existing from engineering_access.hour_exception_requests r
  where (employee_id,period_year,period_month)=(p_employee,p_year,p_month)
    and edit_id is not distinct from p_id and edit_updated_at is not distinct from edit_version
    and r.state='pending' and r.entry=p_entry;
  if existing is null then
    insert into engineering_access.hour_exception_requests(employee_id,period_year,period_month,edit_id,edit_updated_at,
      activity_id,entry,hours,month_hours,requested_by)
    values(p_employee,p_year,p_month,p_id,edit_version,entry.activity_id,p_entry,entry.hours,
      (check_result->>'month_hours')::numeric,auth.uid()) returning id into existing;
  end if;
  return jsonb_build_object('id',existing,'state','pending');
end;
$$;

create function public.kpi_decide_hour_exception(p_id bigint,p_decision text,p_reason text default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  actor jsonb:=public.kpi_access();
  request engineering_access.hour_exception_requests;
  saved jsonb;
begin
  if p_decision is null or p_decision not in ('approved','rejected','cancelled') then
    raise exception 'تصمیم نامعتبر است.' using errcode='22023';
  end if;
  if (actor->>'role') is distinct from 'admin' and (p_decision<>'cancelled'
    or not engineering_access.has_report_permission(actor,'own_entry')) then
    raise exception 'تصمیم‌گیری فقط برای ادمین مجاز است.' using errcode='42501';
  end if;
  select * into request from engineering_access.hour_exception_requests where id=p_id;
  if not found or ((actor->>'role') is distinct from 'admin' and
      request.employee_id is distinct from (actor->>'employee_id')::integer) then
    raise exception 'دسترسی به این درخواست مجاز نیست.' using errcode='42501';
  end if;
  perform 1 from public.monthly_submissions
  where (employee_id,period_year,period_month)=(request.employee_id,request.period_year,request.period_month) for update;
  select * into request from engineering_access.hour_exception_requests where id=p_id for update;
  if request.state<>'pending' then
    raise exception 'این درخواست قبلاً رسیدگی شده است.' using errcode='22023';
  end if;
  p_reason:=nullif(btrim(p_reason),'');
  if p_decision='rejected' and (p_reason is null or length(p_reason)>1000) then
    raise exception 'دلیل رد درخواست را حداکثر در ۱۰۰۰ کاراکتر وارد کنید.' using errcode='22023';
  end if;
  if p_decision='approved' then
    if request.edit_id is not null and not exists(select 1 from public.activity_logs
      where id=request.edit_id and updated_at is not distinct from request.edit_updated_at) then
      raise exception 'ردیف تغییر کرده است. درخواست را رد کنید تا با اطلاعات جدید ارسال شود.' using errcode='22023';
    end if;
    update engineering_access.hour_exception_requests set state='applying',decided_by=auth.uid() where id=p_id;
    saved:=public.kpi_report_action('save',request.period_year,request.period_month,
      request.employee_id,request.edit_id,request.entry);
  end if;
  update engineering_access.hour_exception_requests
  set state=p_decision,decided_at=clock_timestamp(),decided_by=auth.uid(),decision_reason=p_reason where id=p_id;
  return jsonb_build_object('state',p_decision,'activity_log_id',saved->'id');
end;
$$;

revoke all on function public.kpi_hour_limits(integer,integer,integer,integer),
  public.kpi_hour_exceptions(integer,integer,integer),public.kpi_request_hour_exception(integer,integer,integer,bigint,jsonb),
  public.kpi_decide_hour_exception(bigint,text,text) from public,anon,authenticated;
grant execute on function public.kpi_hour_limits(integer,integer,integer,integer),
  public.kpi_hour_exceptions(integer,integer,integer),public.kpi_request_hour_exception(integer,integer,integer,bigint,jsonb),
  public.kpi_decide_hour_exception(bigint,text,text) to authenticated;

CREATE OR REPLACE FUNCTION engineering_access.inspect_entry(e activity_logs, edit_id bigint)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO ''
AS $function$
declare errs text[]:='{}'; warn text[]:='{}'; old public.activity_logs; total numeric; increase boolean; needs_exception boolean:=false; limits engineering_access.hour_limits;
begin
 if edit_id is not null then select * into old from public.activity_logs where id=edit_id and (employee_id,period_year,period_month)=(e.employee_id,e.period_year,e.period_month); if not found then errs:=array_append(errs,'ردیف در گزارش انتخاب‌شده پیدا نشد.'); end if; end if;
 if e.period_year is null or e.period_year not between 1300 and 1500 or e.period_month is null or e.period_month not between 1 and 12 then errs:=array_append(errs,'دورهٔ ثبت نامعتبر است.'); end if;
 if not exists(select 1 from public.personnel p where p.id=e.employee_id and (p.active or old.employee_id=p.id)) then errs:=array_append(errs,'کد پرسنلی نامعتبر یا بایگانی‌شده است.'); end if;
 if not exists(select 1 from public.activities a where a.id=e.activity_id and (a.active or old.activity_id=a.id)) then errs:=array_append(errs,'فعالیت نامعتبر یا بایگانی‌شده است.'); end if;
 if e.project_id is not null and not exists(select 1 from public.projects x where x.id=e.project_id and (x.active or old.project_id=x.id)) then errs:=array_append(errs,'پروژهٔ انتخابی نامعتبر یا بایگانی‌شده است.'); end if;
 if e.stakeholder_id is not null and not exists(select 1 from public.stakeholders x where x.id=e.stakeholder_id and (x.active or old.stakeholder_id=x.id)) then errs:=array_append(errs,'ذینفع انتخابی نامعتبر یا بایگانی‌شده است.'); end if;
 if e.hours is null or e.hours::text in ('NaN','Infinity','-Infinity') or e.hours<0 or e.doc_count is null or e.doc_count<0 or (e.hours=0 and e.doc_count=0) then errs:=array_append(errs,'نفرساعت و تعداد را بررسی کنید؛ حداقل یکی باید مثبت باشد.'); end if;
 if cardinality(errs)=0 then
 if exists(select 1 from public.activity_logs l where (l.employee_id,l.period_year,l.period_month,l.source,l.activity_id,l.hours,l.doc_count)=(e.employee_id,e.period_year,e.period_month,e.source,e.activity_id,e.hours,e.doc_count) and l.id is distinct from edit_id and l.letter_date is not distinct from e.letter_date and l.stakeholder_id is not distinct from e.stakeholder_id and l.project_id is not distinct from e.project_id) then warn:=array_append(warn,'یک ردیف مشابه با همین مقادیر در گزارش این ماه وجود دارد.'); end if;
 select coalesce(sum(hours),0)+e.hours into total from public.activity_logs l where (l.employee_id,l.period_year,l.period_month)=(e.employee_id,e.period_year,e.period_month) and l.id is distinct from edit_id;
 increase:=e.hours>coalesce(old.hours,0);
 if increase then
   select * into limits from engineering_access.hour_limits;
   if e.hours>limits.row_warning then
     warn:=array_append(warn,format('نفرساعت این ردیف از آستانهٔ هشدار (%s) بیشتر است.',limits.row_warning));
   end if;
   if total>limits.month_warning then
     warn:=array_append(warn,format('جمع ماهانه از آستانهٔ هشدار (%s) بیشتر است.',limits.month_warning));
   end if;
   needs_exception:=e.hours>limits.row_limit or total>limits.month_limit;
   if e.hours>limits.row_limit then
     warn:=array_append(warn,format('ثبت بالاتر از سقف هر ردیف (%s) به تأیید ادمین نیاز دارد.',limits.row_limit));
   end if;
   if total>limits.month_limit then
     warn:=array_append(warn,format('ثبت بالاتر از سقف ماهانه (%s) به تأیید ادمین نیاز دارد.',limits.month_limit));
   end if;
 end if;
 end if;
 return jsonb_build_object('errors',errs,'warnings',warn,'exception_required',needs_exception,'month_hours',total);
end $function$;

CREATE OR REPLACE FUNCTION engineering_access.enforce_activity_quality()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r jsonb;
begin
 if new.employee_id is not null and new.period_year is not null and new.period_month is not null then perform pg_advisory_xact_lock(new.employee_id,new.period_year*100+new.period_month); end if;
 r:=engineering_access.inspect_entry(new,case when tg_op='UPDATE' then old.id end);
 if jsonb_array_length(r->'errors')>0 then raise exception '%',r#>>'{errors,0}' using errcode='22023'; end if;
 if (r->>'exception_required')::boolean and not exists(
   select 1 from engineering_access.hour_exception_requests req
   where (req.employee_id,req.period_year,req.period_month)=(new.employee_id,new.period_year,new.period_month)
     and req.state='applying' and req.decided_by=auth.uid()
     and req.edit_id is not distinct from (case when tg_op='UPDATE' then old.id end)
     and req.edit_updated_at is not distinct from (case when tg_op='UPDATE' then old.updated_at end)
     and req.hours=new.hours and req.activity_id=new.activity_id
     and req.month_hours >= (r->>'month_hours')::numeric
 ) then
   raise exception 'سقف نفرساعت رعایت نشده یا جمع ماه بیشتر از مقدار درخواست است. برای مقدار جدید درخواست استثنا ارسال کنید.' using errcode='22023';
 end if;
 if jsonb_array_length(r->'warnings')>0 and length(btrim(coalesce(new.quality_reason,'')))<5 then raise exception 'برای ثبت این ردیف، توضیح کنترل کیفیت (حداقل ۵ کاراکتر) لازم است.' using errcode='22023'; end if;
 return new;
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
if exists(select 1 from engineering_access.hour_exception_requests r
  where (employee_id,period_year,period_month)=(eid,p_year,p_month) and state='pending') then
  raise exception 'پیش از ارسال گزارش، درخواست‌های استثنای نفرساعت این دوره باید تعیین تکلیف شوند.' using errcode='22023';
end if;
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
