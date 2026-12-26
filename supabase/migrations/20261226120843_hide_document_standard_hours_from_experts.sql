CREATE OR REPLACE FUNCTION public.kpi_document_review_matrix()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare actor jsonb:=public.kpi_access();
begin
  if (actor->>'role') is distinct from 'engineering_viewer'
    and not engineering_access.has_report_permission(actor,'own_entry') then
    raise exception 'دسترسی به ماتریس مدارک مجاز نیست.' using errcode='42501';
  end if;
  return jsonb_build_object(
    'project_types',(select jsonb_agg(jsonb_build_object('code',p.code,'label',p.label) order by p.sort_order) from engineering_access.document_project_types p),
    'document_types',(select jsonb_agg(jsonb_build_object('code',d.code,'label',d.label) order by d.sort_order) from engineering_access.review_document_types d),
    'rules',(select jsonb_agg(case when actor->>'role'='expert' then to_jsonb(m)-'standard_hours' else to_jsonb(m) end order by p.sort_order,d.sort_order) from engineering_access.document_review_matrix m
      join engineering_access.document_project_types p on p.code=m.project_type_code
      join engineering_access.review_document_types d on d.code=m.document_type_code),
    'projects',(select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'name',p.name_fa,'contract_no',p.contract_no,'type',p.document_project_type) order by p.name_fa,p.id),'[]'::jsonb)
      from public.projects p where p.active)
  );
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
'projects',coalesce((select jsonb_agg(jsonb_build_object('id',r.id,'name_fa',r.name_fa,'stakeholder_id',r.stakeholder_id) order by r.name_fa) from public.projects r where r.active),'[]'::jsonb),
'logs',coalesce((select jsonb_agg(jsonb_build_object('id',l.id,'employee',jsonb_build_object('id',eid),'period_year',l.period_year,'period_month',l.period_month,'hours',l.hours,'doc_count',l.doc_count,'source',l.source,'activity_id',l.activity_id,'stakeholder_id',l.stakeholder_id,'project_id',l.project_id,'letter_number',l.letter_number,'no_letter_number',l.no_letter_number,'letter_date',l.letter_date,'notes',l.notes,'document_type_code',l.document_type_code,'document_project_type',l.document_project_type,'document_value',l.document_value,'document_effort',l.document_effort,'document_standard_hours',case when actor->>'role'='expert' then null else l.document_standard_hours end,'document_matrix_version',l.document_matrix_version,'activity',jsonb_build_object('general_fa',a.general_fa,'specific_title',a.specific_title),'stakeholder',case when t.id is not null then jsonb_build_object('name_fa',t.name_fa) end) order by l.id) from public.activity_logs l join public.activities a on a.id=l.activity_id left join public.stakeholders t on t.id=l.stakeholder_id where l.employee_id=eid),'[]'::jsonb),
'submissions',coalesce((select jsonb_agg(jsonb_build_object('employee_id',s.employee_id,'period_year',s.period_year,'period_month',s.period_month,'status',s.status,'rejection_reason',s.rejection_reason)) from public.monthly_submissions s where s.employee_id=eid),'[]'::jsonb)) into result from public.personnel p join public.departments d on d.id=p.department_id where p.id=eid;
return result;
end $function$;
