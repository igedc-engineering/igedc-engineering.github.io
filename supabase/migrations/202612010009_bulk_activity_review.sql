-- A null p_id applies the decision to every activity in the pending report.
CREATE OR REPLACE FUNCTION public.kpi_decide_activity_review(p_year integer, p_month integer, p_employee integer, p_requested_at timestamp with time zone, p_id bigint, p_decision text, p_reason text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  actor jsonb:=public.kpi_access();
  report public.monthly_submissions;
  activity public.activity_logs;
  reason text:=nullif(btrim(p_reason),'');
  remaining bigint;
  rejected bigint;
begin
  if not engineering_access.can_review_monthly_report(actor,p_employee) then
    raise exception 'دسترسی به بررسی این گزارش مجاز نیست.' using errcode='42501';
  end if;
  if p_decision is null or p_decision not in ('approved','rejected')
    or (p_decision='rejected' and (reason is null or length(reason)>1000)) then
    raise exception 'تصمیم معتبر و در صورت رد، دلیل حداکثر ۱۰۰۰ کاراکتری وارد کنید.' using errcode='22023';
  end if;

  select s.* into report from public.monthly_submissions s
  where (s.employee_id,s.period_year,s.period_month)=(p_employee,p_year,p_month) for update;
  if not found or report.status<>'pending_review' or report.review_requested_at is distinct from p_requested_at then
    raise exception 'گزارش تغییر کرده یا دیگر در انتظار بررسی نیست. فهرست را به‌روزرسانی کنید.' using errcode='22023';
  end if;
  if p_id is null then
    insert into engineering_access.activity_review_decisions(
      activity_log_id,decision,reason,reviewed_updated_at,reviewed_by
    )
    select l.id,p_decision,case when p_decision='rejected' then reason end,l.updated_at,auth.uid()
    from public.activity_logs l
    where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month)
    on conflict(activity_log_id) do update
    set decision=excluded.decision,reason=excluded.reason,reviewed_updated_at=excluded.reviewed_updated_at,
      reviewed_by=excluded.reviewed_by,reviewed_at=clock_timestamp();

    if not found then
      raise exception 'این گزارش ردیفی برای بررسی ندارد.' using errcode='22023';
    end if;
  else
    select l.* into activity from public.activity_logs l
    where l.id=p_id and (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month);
    if not found then raise exception 'ردیف به این گزارش تعلق ندارد.' using errcode='22023'; end if;

    insert into engineering_access.activity_review_decisions(activity_log_id,decision,reason,reviewed_updated_at,reviewed_by)
    values(activity.id,p_decision,case when p_decision='rejected' then reason end,activity.updated_at,auth.uid())
    on conflict(activity_log_id) do nothing;
    if not found then raise exception 'این ردیف قبلاً بررسی شده است. فهرست را به‌روزرسانی کنید.' using errcode='22023'; end if;
  end if;

select count(*) filter(where d.activity_log_id is null),count(*) filter(where d.decision='rejected')
  into remaining,rejected
  from public.activity_logs l left join engineering_access.activity_review_decisions d on d.activity_log_id=l.id
  where (l.employee_id,l.period_year,l.period_month)=(p_employee,p_year,p_month);

  if remaining=0 then
    if rejected>0 then
      update public.monthly_submissions
      set status='draft',review_requested_at=null,submitted_at=null,approved_by=null,
        rejection_reason='ردیف‌های ردشده را اصلاح کنید یا در صورت ثبت اشتباه حذف کنید، سپس گزارش را دوباره بفرستید.'
      where id=report.id;
      return jsonb_build_object('status','draft');
    end if;
    update public.monthly_submissions
    set status='submitted',submitted_at=now(),approved_by=auth.uid(),rejection_reason=null
    where id=report.id;
    return jsonb_build_object('status','submitted');
  end if;
  return jsonb_build_object('status','pending_review','remaining',remaining);
end;
$function$;
