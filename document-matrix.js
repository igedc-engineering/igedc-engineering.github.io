'use strict';

const documentReviewMatrix = (() => {
  let config=null, loading=null, request=0;
  const field=()=>$('#eDocumentType');
  const format=value=>faN(Number(value));
  const canViewStandardHours=()=>state.role!=='expert';

  function isDocumentReview(){
    const activity=currentActivity();
    return $('#eSource').value==='inquiry'&&activity?.general_fa==='استعلام مهندسی'
      &&activity.specific_title?.trim()==='استعلام فنی';
  }

  function sameEntry(row){
    return row&&String(row.project_id)===$('#eProject').value
      &&String(row.activity_id)===$('#eActivity').value
      &&row.source===$('#eSource').value&&row.document_type_code===field().value;
  }

  function syncEntry(editable=!$('#eSubmit').disabled){
    const show=isDocumentReview();
    $('#documentReviewFields').hidden=!show;
    field().disabled=!editable||!show||!config;
    if(!show){field().value='';return;}
    const hint=$('#documentReviewHint');
    if(!config){hint.textContent='در انتظار دریافت ماتریس مدارک.';return;}
    const code=field().value;
    const project=config.projects.find(row=>String(row.id)===$('#eProject').value);
    const projectType=config.project_types.find(type=>type.code===project?.type);
    const old=editing===null?null:state.logs.find(row=>row.id===editing);
    const saved=sameEntry(old);
    const current=config.rules.find(row=>row.project_type_code===project?.type&&row.document_type_code===code);
    const rate=saved?old.document_standard_hours:current?.standard_hours;
    if(!code){hint.textContent=projectType?`نوع پروژه · ${projectType.label}`:'این پروژه هنوز نوع‌بندی نشده است.';return;}
    const value=saved?old.document_value:current?.value_score;
    const effort=saved?old.document_effort:current?.effort_score;
    if(value==null||effort==null||(canViewStandardHours()&&rate==null)){
      hint.textContent=saved?(canViewStandardHours()?'برای این ردیف معیار ذخیره نشده است.':'برای این ردیف امتیاز ذخیره نشده است.'):
        projectType?'برای این ترکیب هنوز معیار تعریف نشده است.':'این پروژه هنوز نوع‌بندی نشده است.';return;
    }
    hint.textContent=`Value ${format(value)} · Effort ${format(effort)}`;
    if(canViewStandardHours()){
      const count=Number($('#eDocs').value)||0;
      hint.textContent+=` · ${format(rate)} نفرساعت معیار برای هر مدرک`
        +(count>0?` · مجموع معیار ${format(count*rate)} نفرساعت`:'');
    }
  }

  function note(id,message,error=false){
    const node=$('#'+id);
    node.textContent=message;
    node.className='msg '+(error?'err':'ok');
  }

  async function load(editor=false,refresh=false){
    if(config&&!refresh){
      if(editor) renderEditor();
      else syncEntry();
      return;
    }
    if(loading) return loading;
    const ticket=++request;
    if(editor) note('matrixStatus','در حال دریافت ماتریس…');
    loading=(async()=>{
      try{
        const data=await rpc('kpi_document_review_matrix');
        if(ticket!==request) return;
        if(!['project_types','document_types','rules','projects'].every(key=>Array.isArray(data?.[key]))) {
          throw new Error('دریافت ماتریس ممکن نشد.');
        }
        const selected=field().value;
        config=data;
        fillSelect('#eDocumentType',[{v:'',t:'انتخاب نوع مدرک'},...data.document_types.map(d=>({v:d.code,t:d.label}))],selected);
        if(editor&&state.tab==='doc-matrix') renderEditor();
        else if(state.tab==='form') syncEntry();
      }catch(error){
        if(ticket!==request) return;
        if(editor) note('matrixStatus',error.message,true);
        else $('#documentReviewHint').textContent='دریافت ماتریس ممکن نشد. صفحه را دوباره باز کنید.';
      }finally{if(ticket===request)loading=null;}
    })();
    return loading;
  }

  function renderEditor(){
    const ready=config.rules.filter(r=>r.version>0).length;
    note('matrixStatus',`${format(ready)} از ${format(config.rules.length)} ردیف مقدارگذاری شده است.`);
    const container=$('#matrixRules');
    container.innerHTML=config.project_types.map((project,index)=>{
      const rows=config.document_types.map(doc=>{
        const rule=config.rules.find(r=>r.project_type_code===project.code&&r.document_type_code===doc.code);
        return `<form class="matrix-rule" data-project-type="${esc(project.code)}" data-document-type="${esc(doc.code)}">
          <strong dir="ltr">${esc(doc.label)}</strong>
          <label>Value<input name="value" type="number" min="1" max="10" step="1" required value="${rule.value_score??''}"></label>
          <label>Effort<input name="effort" type="number" min="1" max="10" step="1" required value="${rule.effort_score??''}"></label>
          <label>نفرساعت معیار<input name="hours" type="number" min=".01" max="99999999.99" step=".01" required value="${rule.standard_hours??''}"></label>
          <button type="submit" class="ghost">ذخیره</button>
          <span class="matrix-rule-status hint" role="status">${rule.version>0?'ذخیره شده':'تعریف نشده'}</span>
        </form>`;
      }).join('');
      return `<details class="matrix-group"${index===0?' open':''}><summary>${esc(project.label)}</summary>${rows}</details>`;
    }).join('');
    const selected=$('#matrixProject').value;
    fillSelect('#matrixProject',[{v:'',t:'انتخاب پروژه'},...config.projects.map(p=>({v:p.id,t:p.contract_no?`${p.name} · ${p.contract_no}`:p.name}))],selected||'');
    fillSelect('#matrixProjectType',[{v:'',t:'بدون نوع'},...config.project_types.map(t=>({v:t.code,t:t.label}))],'');
    $('#matrixProject').disabled=false;
    syncProject();
  }

  async function saveRule(event){
    event.preventDefault();
    const form=event.target;
    if(!form.matches('.matrix-rule')||!config) return;
    const button=form.querySelector('[type="submit"]');
    if(button.disabled) return;
    const {projectType,documentType}=form.dataset;
    const data=new FormData(form);
    const index=config.rules.findIndex(r=>r.project_type_code===projectType&&r.document_type_code===documentType);
    const row=config.rules[index];
    const message=form.querySelector('.matrix-rule-status');
    const ticket=request;
    button.disabled=true;
    message.textContent='در حال ذخیره…';
    try{
      const saved=await rpc('kpi_save_document_review_rule',{p_project_type:projectType,p_document_type:documentType,
        p_value:Number(data.get('value')),p_effort:Number(data.get('effort')),p_hours:Number(data.get('hours')),p_version:row.version});
      if(ticket!==request) return;
      config.rules[index]=saved;
      const ready=config.rules.filter(r=>r.version>0).length;
      note('matrixStatus',`${format(ready)} از ${format(config.rules.length)} ردیف مقدارگذاری شده است.`);
      message.textContent='ذخیره شد';
    }catch(error){if(ticket===request)message.textContent=error.message;}
    finally{button.disabled=false;}
  }

  function selectedProject(){
    return config?.projects.find(p=>String(p.id)===$('#matrixProject').value);
  }

  function syncProject(){
    const project=selectedProject();
    $('#matrixProjectType').value=project?.type||'';
    $('#matrixProjectType').disabled=$('#matrixProjectSave').disabled=!project;
  }

  async function saveProject(event){
    event.preventDefault();
    const project=selectedProject(),button=$('#matrixProjectSave');
    if(!project||button.disabled) return;
    const type=$('#matrixProjectType').value||null, ticket=request;
    button.disabled=true;
    note('matrixProjectStatus','در حال ذخیره…');
    try{
      const saved=await rpc('kpi_set_document_project_type',{p_project:project.id,p_type:type,p_previous_type:project.type});
      if(ticket!==request) return;
      project.type=saved.type;
      note('matrixProjectStatus','نوع پروژه ذخیره شد.');
    }catch(error){if(ticket===request)note('matrixProjectStatus',error.message,true);}
    finally{if(ticket===request)button.disabled=!selectedProject();}
  }

  function entrySummary(row){
    if(!row.document_type_code) return '';
    const label=config?.document_types.find(d=>d.code===row.document_type_code)?.label||row.document_type_code;
    const hours=row.document_standard_hours;
    const standard=!canViewStandardHours()||hours==null?'':` · معیار ${format(hours*row.doc_count)} نفرساعت`;
    return `<div class="hint matrix-entry-summary"><span dir="ltr">${esc(label)}</span>${standard}</div>`;
  }

  function totalMarkup(actual,standard){
    return `<h3>مقایسه نفرساعت بررسی مدارک</h3><p>معیار <strong>${format(standard)}</strong> نفرساعت · واقعی <strong>${format(actual)}</strong> نفرساعت</p>
      <p class="hint">فقط فعالیت‌هایی که نفرساعت معیار برایشان ذخیره شده است.</p>`;
  }

  function renderAdminTotals(logs){
    const pane=$('#adminDocumentHours');
    const rows=logs.filter(row=>row.document_standard_hours!=null);
    pane.hidden=!rows.length;
    pane.innerHTML=rows.length?totalMarkup(rows.reduce((n,row)=>n+Number(row.hours),0),
      rows.reduce((n,row)=>n+Number(row.document_standard_hours)*row.doc_count,0)):'';
  }

  function addLeadershipTotals(target,organization){
    if(!canViewStandardHours()||organization?.document_standard_hours==null) return;
    const pane=document.createElement('section');
    pane.className='card';
    pane.innerHTML=totalMarkup(organization.document_actual_hours,organization.document_standard_hours);
    target.append(pane);
  }

  function reset(){
    request++;
    loading=null;
    config=null;
    field().replaceChildren();
    $('#documentReviewFields').hidden=true;
    $('#documentReviewHint').textContent='';
    $('#matrixRules').replaceChildren();
    $('#matrixProject').replaceChildren();
    $('#matrixProjectType').replaceChildren();
    $('#matrixProject').disabled=$('#matrixProjectType').disabled=$('#matrixProjectSave').disabled=true;
    note('matrixStatus','');
    note('matrixProjectStatus','');
  }

  function bind(){
    field().onchange=()=>syncEntry();
    $('#eDocs').addEventListener('input',()=>syncEntry());
    $('#matrixRules').addEventListener('submit',saveRule);
    $('#matrixProject').onchange=()=>{syncProject();note('matrixProjectStatus','');};
    $('#matrixProjectForm').onsubmit=saveProject;
    $('#matrixRefresh').onclick=()=>load(true,true);
  }

  return {load,syncEntry,bind,reset,isDocumentReview,entrySummary,renderAdminTotals,addLeadershipTotals,
    entryDocumentType:()=>isDocumentReview()?field().value||null:null};
})();
