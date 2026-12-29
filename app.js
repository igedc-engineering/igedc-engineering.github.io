/* داشبورد عملکرد معاونت مهندسی — بدون وابستگی خارجی (SVG سفارشی) */
'use strict';

const MIN_PASSWORD_LENGTH = 6;
const FA_MONTHS = ['فروردین','اردیبهشت','خرداد','تیر','مرداد','شهریور','مهر','آبان','آذر','دی','بهمن','اسفند'];
const SRC_FA = {pargar:'پرگار', pmis:'PMIS', inquiry:'استعلام', meeting_mission_committee:'جلسات/مأموریت/کمیته',
                procedure:'دستورالعمل', gis:'GIS', other:'سایر'};
const COLORS = ['#1d5bd8','#12b886','#7048e8','#f59f00','#e64980','#15aabf','#2f9e44','#e8590c','#495057','#845ef7'];

const state = { logs:[], personnel:[], activities:[], activityScoreMap:[], activityScores:[], stakeholders:[], projects:[], submissions:[],
                month:null, dept:'', person:'', tabs:[], permissions:[] };

const $ = s => document.querySelector(s);
const baleEntry = new URLSearchParams(window.location.search).get('entry')==='bale';
const fmt = n => (Math.round(n*100)/100).toLocaleString('en-US');
const esc = s => String(s??'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const BASE = (window.SUPA && window.SUPA.url) ? window.SUPA.url : '/api/';
const AUTH_BASE = (window.SUPA && window.SUPA.url) ? window.SUPA.url.replace('/rest/v1/', '/auth/v1/') : '/auth/';
const PUB_KEY = (window.SUPA && window.SUPA.key) ? window.SUPA.key : null;

/* ================= احراز هویت ================= */
let session = null;
function saveSession(s){ session=s; try{ localStorage.setItem('engkpi_session', JSON.stringify(s)); }catch(e){} }
function clearSession(){ session=null; try{ localStorage.removeItem('engkpi_session'); }catch(e){} }

async function authFetch(path, body, method, token){
  const h = {'Content-Type':'application/json'};
  if(PUB_KEY) h['apikey'] = PUB_KEY;
  if(token) h['Authorization'] = 'Bearer ' + token;
  const r = await fetch(AUTH_BASE + path, {method: method||'POST', headers: h,
    body: body ? JSON.stringify(body) : undefined});
  const j = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(j.error_description || j.msg || j.message || j.error || ('خطای ' + r.status));
  return j;
}
function authIdentifier(value){
  const raw=String(value||'').trim();
  const code=asciiDigits(raw);
  return /^[a-z0-9]+$/i.test(code) ? `${code.toLowerCase()}@staff.engkpi.invalid` : raw.toLowerCase();
}
async function login(identifier, password){
  const email=authIdentifier(identifier);
  const s = await authFetch('token?grant_type=password', {email, password});
  saveSession({access_token: s.access_token, refresh_token: s.refresh_token,
               email, username: String(identifier||'').trim()});
}
async function tryRefresh(){
  if(!session || !session.refresh_token) return false;
  try{
    const s = await authFetch('token?grant_type=refresh_token', {refresh_token: session.refresh_token});
    saveSession({access_token: s.access_token, refresh_token: s.refresh_token, email: session.email});
    return true;
  }catch(e){ clearSession(); return false; }
}
async function restoreSession(){
  let raw; try{ raw = localStorage.getItem('engkpi_session'); }catch(e){ return false; }
  if(!raw) return false;
  try{ session = JSON.parse(raw); }catch(e){ clearSession(); return false; }
  try{
    const u = await authFetch('user', null, 'GET', session.access_token);
    session.email = u.email || session.email;
    session.username = session.email?.endsWith('@staff.engkpi.invalid') ? session.email.split('@')[0] : (session.username || session.email);
    saveSession(session);
    return true;
  }catch(e){
    return await tryRefresh();
  }
}
async function logout(){
  try{ await authFetch('logout', null, 'POST', session && session.access_token); }catch(e){}
  clearSession();
  showLogin();
  resetUi();
}
function showLogin(){
  $('#authScreen').style.display = 'flex';
  $('#appRoot').style.display = 'none';
}
function showApp(){
  $('#authScreen').style.display = 'none';
  $('#appRoot').style.display = 'block';
  $('#whoami').textContent = [...new Set([state.positionTitle||ROLE_LABEL[state.role],state.displayName||state.employeeNo||session.username||session.email].filter(Boolean))].join(' · ');
}

async function api(path, opts={}){
  opts.headers = Object.assign({}, opts.headers||{});
  if(PUB_KEY) opts.headers['apikey'] = PUB_KEY;
  if(session && session.access_token) opts.headers['Authorization'] = 'Bearer ' + session.access_token;
  let r = await fetch(BASE + path, opts);
  if(r.status === 401 && await tryRefresh()){          // رفرش خودکار توکن
    opts.headers['Authorization'] = 'Bearer ' + session.access_token;
    r = await fetch(BASE + path, opts);
  }
  if(r.status === 401){ clearSession(); showLogin(); resetUi(); throw new Error('لطفاً دوباره وارد شوید'); }
  if(!r.ok){ let t=''; try{t=(await r.json()).message||''}catch(e){}; throw new Error(r.status+' '+t); }
  const t = await r.text();
  let body=null; try{ body = t? JSON.parse(t): null; }catch(e){ body=t; }
  // پاسخ RPCهای jsonb به‌صورت رشته/آرایه برمی‌گردد؛ همیشه دادهٔ اصلی را برگردان
  return Array.isArray(body)&&body.length===1&&body[0]&&typeof body[0]==='object'&&'r' in body[0] ? body[0].r : body;
}

/* ================= بارگذاری بر اساس نقش ================= */
const ROLE_LABEL={
  admin:'ادمین',expert:'کارشناس',head:'رئیس واحد',engineering_viewer:'معاون مدیر در امور مهندسی',
  management:'مدیر امور مهندسی',executive_viewer:'مدیرعامل',secretary:'منشی'
};
const ADMIN_TABS=['dash','review','scores','doc-matrix','form','table','accounts','access','hours','catalog'];
function tabsForAccess(access){
  if(access.role==='admin') return ADMIN_TABS;
  if(access.role==='secretary') return ['catalog'];
  const permissions=access.permissions||[];
  const tabs=[];
  if(access.employee_id&&permissions.includes('own_entry')) tabs.push('form');
  if(permissions.some(p=>['organization','units','people','projects','stakeholders','activities','sources'].includes(p))) tabs.push('leadership');
  if(access.role==='head'&&permissions.includes('review')) tabs.push('review');
  if(access.role==='engineering_viewer') tabs.push('doc-matrix');
  return tabs;
}
function rpc(name, payload={}){
  return api('rpc/'+name,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
}
async function allPages(path){
  const sep=path.includes('?')?'&':'?';
  const rows=[];
  for(let offset=0;;offset+=500){
    const page=await api(`${path}${sep}offset=${offset}&limit=500`);
    rows.push(...page);
    if(page.length<500) return rows;
  }
}
function currentReportPeriod(date=new Date()){
  const parts=new Intl.DateTimeFormat('en-US-u-ca-persian-nu-latn',{year:'numeric',month:'numeric',timeZone:'Asia/Tehran'}).formatToParts(date);
  return {year:Number(parts.find(p=>p.type==='year').value),month:Number(parts.find(p=>p.type==='month').value)};
}
async function loadAll(){
  const role=state.role, initial=!state.ready,scope=state.demoScope;
  let data;
  if(role==='admin') {
    const [logs,personnel,activities,stakeholders,projects,submissions,activityScoreMap]=await Promise.all([
      allPages('activity_logs?select=id,period_year,period_month,hours,doc_count,document_type_code,document_project_type,document_value,document_effort,document_standard_hours,document_matrix_version,source,letter_number,no_letter_number,letter_date,notes,quality_reason,activity_id,stakeholder_id,project_id,employee:personnel(id,department:departments(id,name_fa),name_en),activity:activities(general_fa,specific_title,effort_score,value_score),stakeholder:stakeholders(name_fa)&order=id'),
      allPages('personnel?select=id,employee_no,name_en,active,department:departments(id,name_fa)&order=name_en,id'),
      allPages('activities?select=id,general_fa,specific_title,effort_score,value_score,avg_hours_doc&order=general_fa,id'),
      allPages('stakeholders?select=id,name_fa,active&order=name_fa,id'),
      allPages('projects?select=id,name_fa,active,stakeholder_id&order=name_fa,id'),
      allPages('monthly_submissions?select=employee_id,period_year,period_month,status,rejection_reason&order=id'),
      rpc('kpi_effort_score_map'),
    ]);
    data={logs,personnel,activities,stakeholders,projects,submissions,activityScoreMap};
    data.projectLoad=await rpc('kpi_project_load',{p_demo:false}).catch(()=>null);
  } else {
    if(!state.tabs.includes('form')) return;
    data=await rpc('kpi_expert_form');
  }
  if(!session || state.role!==role || state.demoScope!==scope) return;
  const {projectLoad=null,logs,personnel,activities=[],stakeholders=[],projects=[],submissions,scope:deptScope=null,activityScoreMap=[]}=data;
  if(role==='admin'&&Array.isArray(activityScoreMap)){
    const scoreMap=new Map(activityScoreMap.map(x=>[`${x.department_id}:${x.activity_id}`,Number(x.effort_score)]));
    logs.forEach(l=>{const key=`${l.employee?.department?.id}:${l.activity_id}`;if(l.activity&&scoreMap.has(key))l.activity.effort_score=scoreMap.get(key);});
  }
  Object.assign(state,{logs,personnel,activities,activityScoreMap,stakeholders,projects,submissions,projectLoad,deptScope,loadedAt:new Date()});
  const months=[...new Set(logs.map(periodKey))].sort((a,b)=>a-b);
  const {year:yr,month:mo}=currentReportPeriod();
  state.month=months.includes(state.month)?state.month:(months.at(-1)||yr*100+mo);
  if(role==='admin') fillDashboardFilters();
  if(state.tabs.includes('form')){
    const year=initial?yr:Number($('#eYear').value)||yr, month=initial?mo:Number($('#eMonth').value)||mo;
    const person=role!=='admin'?state.employeeId:(initial?'':$('#ePerson').value);
    const years=[...new Set([yr-1,yr,yr+1,year,...months.map(m=>Math.floor(m/100)),...submissions.map(s=>s.period_year)])].sort((a,b)=>a-b);
    fillSelect('#eYear',years.map(v=>({v,t:v})),year);
    fillSelect('#eMonth',FA_MONTHS.map((t,i)=>({v:i+1,t})),month);
    fillSelect('#ePerson',[...(role==='admin'?[{v:'',t:'انتخاب کارشناس'}]:[]),...personnel.filter(p=>p.active).map(p=>({v:p.id,t:`${p.name_en} (${p.employee_no}) — ${p.department.name_fa}`}))],person);
    $('#ePerson').disabled=role!=='admin';
    const selectedStake=initial?'':$('#eStake').value;
    fillSelect('#eStake',[{v:'',t:'انتخاب ذی‌نفع'},...stakeholders.filter(s=>s.active!==false||String(s.id)===selectedStake).map(s=>({v:s.id,t:s.name_fa})),{v:'none',t:'بدون ذی‌نفع'}],selectedStake);
    fillReportProjects(initial?'':$('#eProject').value);
    if(initial) fillReportSources();
    refreshActivities(initial?'':$('#eActivity').value);
  }
  state.ready=true;
  const n=logs.reduce((sum,l)=>sum+(l.event_count??1),0);
  $('#loadState').textContent=role!=='admin'?'فرم گزارش ماهانهٔ شما':`${fmt(n)} رویداد · ${personnel.length} نفر`;
}

function fillSelect(sel, items, val){
  const el=$(sel); el.innerHTML = items.map(i=>`<option value="${esc(i.v)}">${esc(i.t)}</option>`).join('');
  if(val!==undefined && val!==null) el.value=String(val);
}

/* ================= حالت آزمایشی و فیلترها ================= */
const DEMO_MONTHS=[140501,140502,140503,140504,140505,140506];
const dashboardData=()=>state.demo ? state.demoData : state;
const demoPeriodLabel=m=>m===140506?'واقعی':'آزمایشی';
let personOptions=[],visiblePersonOptions=[],personHighlight=-1;
function personSearchKey(value){
  return asciiDigits(String(value??'').normalize('NFKD')).toLowerCase()
    .replace(/\p{M}/gu,'').replace(/[يى]/g,'ی').replace(/ك/g,'ک')
    .replace(/[\u200c\u200d]/g,' ').trim();
}

function matchingPersonOptions(people,query){
  const terms=personSearchKey(query).split(/\s+/).filter(Boolean);
  return people.filter(option=>terms.every(term=>option.key.includes(term)));
}

function fillReportProjects(selected=$('#eProject').value){
  const projects=state.projects.filter(p=>p.active!==false||String(p.id)===String(selected));
  const other=projects.find(p=>personSearchKey(p.name_fa)==='سایر موارد');
  const options=projects.filter(p=>p!==other).map(p=>({v:p.id,t:p.name_fa}));
  if(other) options.push({v:other.id,t:other.name_fa});
  fillSelect('#eProject',[{v:'',t:'انتخاب پروژه'},...options],selected);
}

function selectProjectStakeholder(){
  const project=state.projects.find(p=>String(p.id)===$('#eProject').value);
  const id=project?.stakeholder_id;
  const value=id==null?'':String(id);
  $('#eStake').value=[...$('#eStake').options].some(o=>o.value===value)?value:'';
}
const reportPickerFields=['eProject','eStake','eSource','eActivity'];
const reportPickers=new Map();

function setupReportPickers(){
  reportPickerFields.forEach(id=>{
    const select=$('#'+id),input=$('#'+id+'Picker'),list=$('#'+id+'Options');
    let matches=[],highlight=-1;
    const displayValue=()=>select.value?select.selectedOptions[0]?.textContent||'':'';
    const close=()=>{
      list.hidden=true;
      input.value=displayValue();
      input.setAttribute('aria-expanded','false');
      input.removeAttribute('aria-activedescendant');
      highlight=-1;
    };
    const highlightOption=(index)=>{
      highlight=index;
      const children=[...list.querySelectorAll('[data-picker-index]')];
      children.forEach((node,i)=>node.classList.toggle('highlight',i===index));
      const node=children[index];
      if(node){
        input.setAttribute('aria-activedescendant',node.id);
        node.scrollIntoView({block:'nearest'});
      }else input.removeAttribute('aria-activedescendant');
    };
    const show=(query='')=>{
      if(input.disabled)return;
      const options=[...select.options].filter(o=>o.value&&!o.disabled&&!o.hidden).map(o=>({
        value:o.value,label:o.textContent,key:personSearchKey(o.textContent)
      }));
      matches=matchingPersonOptions(options,query);
      if(id==='eProject'){
        const other=options.find(o=>o.key==='سایر موارد');
        if(other&&!matches.includes(other))matches.push(other);
      }
      list.innerHTML=matches.length?matches.map(({value,label},index)=>
        `<div id="${id}Option${index}" role="option" aria-selected="${value===select.value}" data-picker-index="${index}">${esc(label)}</div>`
      ).join(''):'<div role="option" aria-disabled="true">گزینه‌ای پیدا نشد.</div>';
      list.hidden=false;
      list.scrollTop=0;
      input.setAttribute('aria-expanded','true');
      highlightOption(-1);
    };
    const choose=(option)=>{
      if(!option)return;
      select.value=option.value;
      close();
      select.dispatchEvent(new Event('change',{bubbles:true}));
    };
    input.addEventListener('focus',()=>{input.select();show();});
    input.addEventListener('click',()=>{if(list.hidden)show();});
    input.addEventListener('input',()=>show(input.value));
    input.addEventListener('blur',close);
    input.addEventListener('keydown',e=>{
      if(e.key==='Escape'&&!list.hidden){e.preventDefault();close();return;}
      if(e.key==='Enter'&&!list.hidden){
        e.preventDefault();
        choose(matches[highlight===-1&&matches.length===1?0:highlight]);
        return;
      }
      if(e.key!=='ArrowDown'&&e.key!=='ArrowUp')return;
      e.preventDefault();
      if(list.hidden)show();
      if(matches.length)highlightOption(highlight<0
        ?(e.key==='ArrowDown'?0:matches.length-1)
        :(highlight+(e.key==='ArrowDown'?1:-1)+matches.length)%matches.length);
    });
    list.addEventListener('mousedown',e=>e.preventDefault());
    list.addEventListener('click',e=>{
      const choice=e.target.closest('[data-picker-index]');
      if(choice)choose(matches[Number(choice.dataset.pickerIndex)]);
    });
    let lastValue,lastOption,lastEnabled;
    reportPickers.set(id,{sync(enabled){
      input.disabled=!enabled;
      if(lastValue!==select.value||lastOption!==select.options[0]||lastEnabled!==enabled)close();
      lastValue=select.value;
      lastOption=select.options[0];
      lastEnabled=enabled;
    }});
  });
}

function syncReportPickers(editable){
  let enabled=editable;
  for(const id of reportPickerFields){
    const picker=reportPickers.get(id);
    if(picker)picker.sync(enabled);
    enabled=enabled&&Boolean($('#'+id).value);
  }
  documentReviewMatrix.syncEntry(editable);
}

function closePersonFilter(){
  const input=$('#fPerson'), menu=$('#personFilterOptions');
  input.value=personOptions.find(option=>option.id===state.person)?.label||'';
  input.setAttribute('aria-expanded','false');
  input.removeAttribute('aria-activedescendant');
  menu.hidden=true;
  menu.textContent='';
  visiblePersonOptions=[];
  personHighlight=-1;
}

function showPersonOptions(query=''){
  const input=$('#fPerson'), menu=$('#personFilterOptions');
  visiblePersonOptions=matchingPersonOptions([{id:'',label:'همه',key:'همه'},...personOptions],query);
  menu.innerHTML=visiblePersonOptions.length?visiblePersonOptions.map(({id,label},i)=>
    `<div id="personFilterOption${i}" role="option" aria-selected="${id===state.person}" data-person-index="${i}">${esc(label)}</div>`
  ).join(''):'<div role="option" aria-disabled="true">کارشناسی پیدا نشد.</div>';
  personHighlight=-1;
  input.removeAttribute('aria-activedescendant');
  input.setAttribute('aria-expanded','true');
  menu.hidden=false;
  menu.scrollTop=0;
}

function choosePerson(option){
  if(!option) return;
  state.person=option.id;
  if(officialManagement()&&state.dept&&state.person&&option.department!==state.dept) state.dept='';
  syncFilters();
  render();
}

function setupPersonFilter(){
  const input=$('#fPerson'), menu=$('#personFilterOptions');
  const open=()=>{if(menu.hidden){showPersonOptions();input.select();}};
  input.addEventListener('focus',open);
  input.addEventListener('click',open);
  input.addEventListener('input',()=>showPersonOptions(input.value));
  input.addEventListener('blur',closePersonFilter);
  menu.addEventListener('mousedown',event=>{if(event.target.closest('[data-person-index]')) event.preventDefault();});
  menu.addEventListener('click',event=>{
    const option=event.target.closest('[data-person-index]');
    if(option) choosePerson(visiblePersonOptions[Number(option.dataset.personIndex)]);
  });
  input.addEventListener('keydown',event=>{
    if(event.isComposing) return;
    if(event.key==='Escape'&&!menu.hidden){
      event.preventDefault();
      closePersonFilter();
    }else if(event.key==='Enter'&&!menu.hidden){
      event.preventDefault();
      choosePerson(visiblePersonOptions[personHighlight]||(visiblePersonOptions.length===1?visiblePersonOptions[0]:null));
    }else if(event.key==='ArrowDown'||event.key==='ArrowUp'){
      event.preventDefault();
      if(menu.hidden) showPersonOptions();
      if(!visiblePersonOptions.length) return;
      const options=menu.querySelectorAll('[data-person-index]'), last=visiblePersonOptions.length-1;
      options[personHighlight]?.classList.remove('is-highlighted');
      personHighlight=event.key==='ArrowDown'?Math.min(personHighlight+1,last):personHighlight<0?last:Math.max(0,personHighlight-1);
      const active=options[personHighlight];
      active.classList.add('is-highlighted');
      input.setAttribute('aria-activedescendant',active.id);
      active.scrollIntoView({block:'nearest'});
    }
  });
}

function fillDashboardFilters(){
  const {logs,personnel}=dashboardData();
  const months=state.demo?DEMO_MONTHS:state.role==='management'?managementPeriods():[...new Set(logs.map(periodKey))].sort((a,b)=>a-b);
  const yearMonth=months.includes(state.month)?state.month:(months.at(-1)||state.month);
  state.month=yearMonth;
  fillSelect('#fMonth',(months.length?months:[state.month]).map(m=>({v:m,t:`${FA_MONTHS[m%100-1]} ${Math.floor(m/100)}${state.demo?' — '+demoPeriodLabel(m):''}`})),state.month);
  const depts=[...new Set(personnel.map(p=>p.department.name_fa))].sort();
  fillSelect('#fDept',[{v:'',t:'همه'},...depts.map(d=>({v:d,t:d}))],state.dept);
  personOptions=personnel.map(p=>({
    id:String(p.id),label:p.employee_no?`${p.name_en} (${p.employee_no})`:p.name_en,
    key:personSearchKey(`${p.name_en} ${p.employee_no??''}`),department:p.department.name_fa
  }));
  if(state.person&&!personOptions.some(option=>option.id===state.person)) state.person='';
  closePersonFilter();
}
function updateScopeNote(){
  const box=$('#scopeNote'), depts=state.deptScope?.departments;
  const show=state.role==='head'&&state.tab==='dash'&&Array.isArray(depts)&&depts.length>0;
  box.hidden=!show;
  if(show){
    box.innerHTML=`<strong>نمای واحد شما</strong><p>رییس دپارتمان: فقط آمار واحدهای ${depts.map(d=>`«${esc(d)}»`).join(' و ')} نمایش داده می‌شود. برای دیدن ارقام واحدهای دیگر با ادمین تماس بگیرید.</p>`;
  }
}
function updateDemoUi(){
  const box=$('#dataMode'), btn=$('#btnDemo');
  box.hidden=state.tab!=='dash'||!['admin','management'].includes(state.role);
  box.dataset.demo=String(Boolean(state.demo));
  btn.setAttribute('aria-pressed',String(Boolean(state.demo)));
  btn.textContent=state.demo?'بازگشت به داده‌های واقعی':'نمایش داده‌های آزمایشی';
  $('#trendDemoLabel').hidden=!state.demo;
  $('#dataModeLabel').textContent=state.demo?`حالت آزمایشی · ${FA_MONTHS[state.month%100-1]} ${demoPeriodLabel(state.month)}`:'داده‌های واقعی';
  $('#dataModeInfo').textContent=state.demo?'فروردین تا مرداد ۱۴۰۵ ساختگی‌اند؛ شهریور واقعی است. از مقایسه‌های این نما برای ارزیابی عملکرد استفاده نکنید.':'حالت آزمایشی فقط برای بررسی نمودارهاست.';
}
function exitDemo(){
  if(!state.demo) return;
  state.demo=false;
  Object.assign(state,state.realFilters);
  state.realFilters=null;
  fillDashboardFilters();
  render();
}
async function toggleDemo(){
  if(state.tab!=='dash'||!['admin','management'].includes(state.role)) return;
  $('#demoMsg').textContent='';
  if(state.demo){ exitDemo(); return; }
  const scope=state.demoScope, role=state.role, btn=$('#btnDemo');
  btn.disabled=true;
  try{
    let data=state.demoData;
    if(!data){
      const [base,projectLoad]=await Promise.all([rpc('kpi_demo_dashboard'),rpc('kpi_project_load',{p_demo:true}).catch(()=>null)]);
      data={...base,projectLoad};
    }
    if(!session||scope!==state.demoScope||role!==state.role||state.tab!=='dash') return;
    state.realFilters={month:state.month,dept:state.dept,person:state.person};
    state.demoData=data;
    state.demo=true;
    state.month=140505;
    fillDashboardFilters();
    render();
  }catch(e){
    if(state.demo) exitDemo();
    if(scope===state.demoScope) $('#demoMsg').textContent='داده‌های آزمایشی بارگذاری نشدند. دوباره تلاش کنید.';
  }finally{ btn.disabled=false; }
}

function officialManagement(){ return state.role==='management'&&!state.demo; }
function periodKey(row){ return row.period_year*100+row.period_month; }
function periodOffset(period, offset){
  const index=Math.floor(period/100)*12+period%100-1+offset;
  return Math.floor(index/12)*100+index%12+1;
}
function monthRange(end, count){
  return Array.from({length:count},(_,i)=>periodOffset(end,i-count+1));
}
function managementPeriods(){
  const current=new Intl.DateTimeFormat('en-US-u-ca-persian',
    {year:'numeric',month:'numeric',timeZone:'Asia/Tehran'}).formatToParts(new Date());
  const today=Number(current.find(p=>p.type==='year').value)*100+Number(current.find(p=>p.type==='month').value);
  const recorded=new Set([...state.logs,...state.submissions].map(periodKey));
  const latest=[...recorded].reduce((max,key)=>Math.max(max,key),today);
  return [...new Set([...recorded,...monthRange(latest,12)])].sort((a,b)=>a-b);
}
function filtered(useMonth=true){
  const y=Math.floor(state.month/100), m=state.month%100;
  return dashboardData().logs.filter(l=>
    (!useMonth || (l.period_year===y && l.period_month===m)) &&
    (!state.dept || (l.employee && l.employee.department.name_fa===state.dept)) &&
    (!state.person || (l.employee && String(l.employee.id)===state.person)));
}
function roster(){ // تعداد افراد فعال (با اعمال فیلتر دپارتمان/نفر)
  return dashboardData().personnel.filter(p=>p.active &&
    (!state.dept || p.department.name_fa===state.dept) &&
    (!state.person || String(p.id)===state.person));
}

/* ================= نمودارهای خوانا (HTML + SVG سفارشی) ================= */
function emptyBox(msg){ return `<div class="empty">${esc(msg)}</div>`; }

function departmentCapacityChart(rows,{period,hoursLabel}){
  if(!rows.length) return emptyBox('داده‌ای برای مقایسهٔ بار و ظرفیت وجود ندارد.');

  const maximum=Math.max(1,...rows.map(row=>Math.max(row.v,row.capacity)));
  const approxStep=Math.max(1,maximum/6);
  const magnitude=10**Math.floor(Math.log10(approxStep));
  const step=[1,2,2.5,5,10].find(value=>value*magnitude>=approxStep)*magnitude;
  const ticks=Math.ceil(maximum/step);
  const limit=ticks*step;
  const left=198, right=748, top=10, rowHeight=51;
  const bottom=top+rows.length*rowHeight;
  const width=830, height=bottom+29;
  const x=value=>left+(right-left)*value/limit;
  const axis=Array.from({length:ticks+1},(_,index)=>{
    const value=index*step, position=x(value);
    return `<line x1="${position}" x2="${position}" y1="${top}" y2="${bottom}"></line>
      <text x="${position}" y="${bottom+19}" text-anchor="middle">${faN(value)}</text>`;
  }).join('');
  const series=[
    {key:'v',label:hoursLabel,kind:'load'},
    {key:'capacity',label:'ظرفیت مبنا',kind:'baseline'}
  ];
  const bars=rows.map((row,index)=>{
    const y=top+index*rowHeight;
    return `<g><title>${esc(row.t)} · ${esc(hoursLabel)} ${faN(row.v)} · ظرفیت مبنا ${faN(row.capacity)} ساعت · ${actLabel(row.n)}</title>
      <text class="capacity-name" x="${left-12}" y="${y+20}" text-anchor="end">${esc(trunc(row.t,24))}</text>
      <text class="capacity-count" x="${left-12}" y="${y+36}" text-anchor="end">${actLabel(row.n)}</text>
      ${series.map(({key,kind},i)=>{
        const value=row[key], barY=y+4+i*16;
        return `<rect class="capacity-${kind}" x="${left}" y="${barY}" width="${x(value)-left}" height="15"></rect>
          <text class="capacity-value" x="${x(value)+7}" y="${barY+12}" text-anchor="start">${faN(value)}</text>`;
      }).join('')}
    </g>`;
  }).join('');
  const legend=series.map(({label,kind})=>`<span><i class="capacity-${kind}" aria-hidden="true"></i>${esc(label)}</span>`).join('');
  const lead=rows[0];
  const ratio=lead.capacity>0?`، معادل ${faN(100*lead.v/lead.capacity)}٪ ظرفیت`:'';
  return `<div class="capacity-compare">
    <aside class="capacity-notes">
      <h4>مبنای مقایسه</h4><p>تعداد افراد فعال در محدودهٔ انتخاب‌شده × ۱۸۰ ساعت در ماه</p>
      ${lead.v>0?`<h4>${esc(lead.t)}</h4><p>${faN(lead.v)} ساعت از ${faN(lead.capacity)} ساعت ظرفیت مبنا${ratio}</p>`:''}
      <p class="capacity-note">پوشش گزارش‌دهی را هنگام تفسیر ظرفیت در نظر بگیرید.</p>
    </aside>
    <figure class="capacity-figure">
      <figcaption>${esc(hoursLabel)} و ظرفیت مبنا · ${esc(period)}</figcaption>
      <div class="capacity-scroll" tabindex="0" aria-label="پیمایش نمودار بار و ظرفیت">
        <svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="بار دپارتمان‌ها در مقابل ظرفیت">
          <desc>${rows.map(row=>`${esc(row.t)}: ${faN(row.v)} ساعت کار و ${faN(row.capacity)} ساعت ظرفیت`).join('؛ ')}</desc>
          <g class="capacity-axis">${axis}<line x1="${left}" x2="${right}" y1="${bottom}" y2="${bottom}"></line></g>
          ${bars}
        </svg>
      </div>
      <div class="capacity-legend">${legend}</div>
    </figure>
  </div>`;
}

/* نوار افقی RTL — اعداد همیشه در جلو (بیرونِ سرِ) میله؛ تعداد فعالیت در کنار نفرساعت */
function hbar(data, opt={}){
  if(!data.length) return emptyBox('داده‌ای برای نمایش نیست');
  const max=Math.max(...data.map(d=>Number(d.v)||0),1);
  const labelW=opt.labelW||200;
  const unit=opt.unit||'';
  const withCount=opt.count!==false&&data.some(d=>d.n!=null);
  let s=`<div class="hbar-list${withCount?' has-count':''}" style="--hbar-label-w:${labelW}px">`;
  data.forEach((d,i)=>{
    const val=Math.max(0, Number(d.v)||0);
    const ratio=max>0 ? Math.min(1, val/max) : 0;
    const c=d.c||COLORS[i%COLORS.length];
    const cnt=d.n==null?null:Number(d.n)||0;
    const titleTxt=(d.sub ? `${d.t} — ${d.sub}: ` : `${d.t}: `)+`${fmt(val)}${unit}${cnt!=null?' · '+actLabel(cnt):''}`;
    const barStyle=val>0
      ? `width:calc((100% - var(--hbar-val-reserve, 104px)) * ${ratio.toFixed(4)});min-width:6px;background:${c}`
      : `width:0;min-width:0;background:${c}`;
    s+=`<div class="hbar-row" title="${esc(titleTxt)}">`+
         `<div class="hbar-label">`+
           `<div class="hbar-title">${esc(d.t)}</div>`+
           (d.sub ? `<div class="hbar-sub">${esc(d.sub)}</div>` : '')+
         `</div>`+
         `<div class="hbar-track">`+
           `<div class="hbar-fill" style="${barStyle}"></div>`+
           `<span class="hbar-val">${fmt(val)}${esc(unit)}</span>`+
           (cnt!=null ? `<span class="hbar-count">${actLabel(cnt)}</span>` : '')+
         `</div>`+
       `</div>`;
  });
  return s+'</div>';
}
function trunc(s,n){ s=String(s??''); return s.length>n? s.slice(0,n-1)+'…':s; }

/* نوار عمودی (روند ماهانه) — با تعداد فعالیت زیر هر ماه */
function vbar(data, opt={}){
  if(!data.length) return emptyBox('داده‌ای برای نمایش نیست');
  const hasCount=data.some(d=>d.n!=null);
  const W=opt.w||560, H=hasCount?266:248, padL=60, padR=14, padT=30, padB=hasCount?64:46;
  const unit=opt.unit||'نفرساعت';
  const max=Math.max(...data.map(d=>d.v),1);
  const bw=Math.min(58,(W-padL-padR)/data.length-14);
  let s=`<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" style="direction:ltr">`;
  for(let g=0; g<=4; g++){
    const y=padT+(H-padT-padB)*g/4, val=max*(4-g)/4;
    s+=`<line x1="${padL}" y1="${y}" x2="${W-padR}" y2="${y}" stroke="#e2e8f0" stroke-dasharray="${g===4?'':'3 3'}"/>`;
    s+=`<text x="${padL-8}" y="${y+4}" text-anchor="end" font-size="10.5" fill="#475569">${fmt(val)}</text>`;
  }
  s+=`<text x="${padL}" y="12" text-anchor="start" font-size="10.5" fill="#64748b">${esc(unit)}</text>`;
  if(hasCount) s+=`<text x="${W-padR}" y="12" text-anchor="end" direction="rtl" font-size="10.5" fill="#64748b">تعداد فعالیت زیر هر ستون</text>`;
  const step=(W-padL-padR)/data.length;
  data.forEach((d,i)=>{
    const h=(H-padT-padB)*d.v/max, x=padL+step*i+(step-bw)/2, y=H-padB-h;
    s+=`<g><title>${esc(d.t)}${d.t2?' '+esc(d.t2):''}: ${d.v==null?'داده در دسترس نیست':fmt(d.v)+' '+unit}${d.n!=null?' · '+fmt(d.n)+' فعالیت':''}</title>`;
    if(d.v!=null) s+=`<rect x="${x}" y="${y}" width="${bw}" height="${Math.max(h,2)}" rx="6" fill="${d.c||'#1d5bd8'}"/>`;
    s+=`<text x="${x+bw/2}" y="${y-7}" text-anchor="middle" font-size="11" font-weight="700" fill="#0f172a">${d.v==null?'—':fmt(d.v)}</text>`;
    s+=`<text x="${x+bw/2}" y="${H-padB+17}" text-anchor="middle" direction="rtl" font-size="11.5" font-weight="700" fill="#334155">${esc(d.t)}</text>`;
    if(d.t2) s+=`<text x="${x+bw/2}" y="${H-padB+32}" text-anchor="middle" direction="rtl" font-size="10" fill="#64748b">${esc(d.t2)}</text>`;
    if(d.n!=null) s+=`<text x="${x+bw/2}" y="${H-8}" text-anchor="middle" direction="rtl" font-size="10.5" font-weight="700" fill="#1d5bd8">${fmt(d.n)} فعالیت</text>`;
    s+=`</g>`;
  });
  return s+'</svg>';
}

/* دایره‌ای (دونات) — حلقه SVG تمیز + راهنمای خوانای RTL */
function donutLabelLayout(data,total,radius){
  const sides=[[],[]];
  let start=-Math.PI/2;
  const empty=[];
  data.forEach((row,index)=>{
    if(row.v<=0){empty.push({row,index});return;}
    const arc=2*Math.PI*row.v/total;
    const angle=start+arc/2;
    sides[Math.cos(angle)<0?0:1].push({row,index,angle,sin:Math.sin(angle)});
    start+=arc;
  });
  for(const point of empty){
    sides[sides[0].length<=sides[1].length?0:1].push({...point,sin:2});
  }
  const spacing=45;
  const height=Math.max(148,(Math.max(...sides.map(side=>side.length))-1)*spacing+49);
  const labels=sides.flatMap((side,sideIndex)=>{
    const direction=sideIndex===0?-1:1;
    const sorted=side.sort((a,b)=>a.sin-b.sin);
    let bottom=-Infinity;
    return sorted.map((point,i)=>{
      const target=height/2+point.sin*radius;
      const upper=height-24-(sorted.length-1-i)*spacing;
      const y=Math.min(upper,Math.max(22,bottom+spacing,target));
      bottom=y;
      return {...point,direction,y};
    });
  });
  return {width:344,height,labels};
}

function donut(data,opt={}){
  if(!data.length) return emptyBox('داده‌ای برای نمایش نیست');
  const total=data.reduce((sum,row)=>sum+row.v,0);
  // Convert the former 180-unit SVG to its 190px display scale before shrinking.
  const scale=0.7*(opt.source?1:190/180);
  const r=(opt.source?69:68)*scale, ir=45*scale;
  const {width,height,labels}=donutLabelLayout(data,total,r);
  const cx=width/2, cy=height/2;
  const palette=opt.colors||COLORS;
  const unit=opt.unit||'';
  const percentLabel=value=>{
    const share=percent(value,total);
    return share>0&&share<0.01?'کمتر از ۰٫۰۱٪':`${faN(share)}٪`;
  };
  const itemTitle=row=>`${row.t}، ${faN(row.v)}${unit} (${percentLabel(row.v)})${row.n==null?'':`، ${actLabel(row.n)}`}`;
  let start=-Math.PI/2;
  let svg=`<svg class="donut-annotated" viewBox="0 0 ${width} ${height}" direction="ltr" role="img" aria-label="نمودار دایره‌ای"><desc>${data.map(row=>esc(itemTitle(row))).join('؛ ')}</desc>`;
  const strokeWidth=r-ir, middleRadius=(r+ir)/2;
  if(!total) svg+=`<circle cx="${cx}" cy="${cy}" r="${middleRadius}" fill="none" stroke="#dae7e4" stroke-width="${strokeWidth}"/>`;
  for(const [index,row] of data.entries()){
    if(row.v<=0) continue;
    const color=palette[index%palette.length], title=esc(itemTitle(row));
    if(row.v===total){
      svg+=`<circle cx="${cx}" cy="${cy}" r="${middleRadius}" fill="none" stroke="${color}" stroke-width="${strokeWidth}"><title>${title}</title></circle>`;
      continue;
    }
    const arc=2*Math.PI*row.v/total, finish=start+arc, large=arc>Math.PI?1:0;
    const point=(angle,radius)=>`${cx+radius*Math.cos(angle)} ${cy+radius*Math.sin(angle)}`;
    svg+=`<path d="M${point(start,r)} A${r} ${r} 0 ${large} 1 ${point(finish,r)} L${point(finish,ir)} A${ir} ${ir} 0 ${large} 0 ${point(start,ir)} Z" fill="${color}" stroke="#fff" stroke-width="1.3"><title>${title}</title></path>`;
    start=finish;
  }
  const center=opt.center===undefined?faN(total):faN(opt.center)+(opt.centerSuffix||'');
  svg+=`<text x="${cx}" y="${cy+(opt.centerLabel?-2:5)}" text-anchor="middle" font-size="${center.length>7?12:15}" font-weight="700" fill="#0f172a">${esc(center)}</text>`;
  if(opt.centerLabel){
    svg+=`<text x="${cx}" y="${cy+12}" text-anchor="middle" direction="rtl" font-size="8.5" fill="#475569">${esc(opt.centerLabel)}</text>`;
  }
  for(const {row,index,angle,direction,y} of labels){
    const color=palette[index%palette.length], x=cx+direction*108;
    const lineEnd=cx+direction*56;
    if(angle!==undefined){
      const ax=cx+(r+1)*Math.cos(angle), ay=cy+(r+1)*Math.sin(angle);
      svg+=`<path class="donut-leader" d="M${ax} ${ay} L${cx+direction*53} ${ay} L${lineEnd} ${y}" stroke="${color}" fill="none"/>`;
    }
    svg+=`<text x="${x}" y="${y-8}" text-anchor="middle" direction="rtl"><title>${esc(itemTitle(row))}</title>`+
      `<tspan x="${x}" class="donut-annotation-name">${esc(trunc(row.t,19))}</tspan>`+
      `<tspan x="${x}" dy="13" class="donut-annotation-value">${faN(row.v)}${esc(unit)} · ${esc(percentLabel(row.v))}</tspan>`+
      (row.n==null?'':`<tspan x="${x}" dy="12" class="donut-annotation-count">${actLabel(row.n)}</tspan>`)+
      `</text>`;
  }
  svg+='</svg>';
  const legend=data.map((row,index)=>
    `<div class="donut-item">`+
      `<span class="donut-item-lbl"><span class="donut-dot" style="background:${palette[index%palette.length]}"></span><span class="donut-name">${esc(row.t)}</span></span>`+
      `<span class="donut-meta"><b>${fmt(row.v)}${esc(unit)}</b> (${esc(percentLabel(row.v))})`+
      (row.n==null?'':`<small class="donut-count">${actLabel(row.n)}</small>`)+
      `</span></div>`
  ).join('');
  return `<div class="donut-wrap${opt.source?' source-donut-wrap':''}">${svg}<div class="donut-legend">${legend}</div></div>`;
}

/* حبابی Value-Effort */
function bubbles(pts){
  if(!pts.length) return emptyBox('داده‌ای برای نمایش نیست');
  const W=520,H=300,padL=46,padR=18,padT=26,padB=44;
  const maxX=10.5,minX=.5,maxY=10.5,minY=.5;
  const maxH=Math.max(...pts.map(p=>p.h),1);
  const X=v=>padL+(W-padL-padR)*(v-minX)/(maxX-minX);
  const Y=v=>H-padB-(H-padT-padB)*(v-minY)/(maxY-minY);
  let s=`<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" style="direction:ltr">`;
  for(let g=1;g<=10;g++){
    s+=`<line x1="${X(g)}" y1="${padT}" x2="${X(g)}" y2="${H-padB}" stroke="#e2e8f0" stroke-opacity=".75"/>`;
    s+=`<text x="${X(g)}" y="${H-padB+16}" text-anchor="middle" font-size="10.5" fill="#475569">${g}</text>`;
  }
  for(let g=1;g<=10;g++){
    s+=`<line x1="${padL}" y1="${Y(g)}" x2="${W-padR}" y2="${Y(g)}" stroke="#e2e8f0" stroke-opacity=".75"/>`;
    s+=`<text x="${padL-9}" y="${Y(g)+4}" text-anchor="end" font-size="10.5" fill="#475569">${g}</text>`;
  }
  s+=`<line x1="${X(4.5)}" y1="${padT}" x2="${X(4.5)}" y2="${H-padB}" stroke="#94a3b8" stroke-dasharray="4 4"/>`;
  s+=`<line x1="${padL}" y1="${Y(5.5)}" x2="${W-padR}" y2="${Y(5.5)}" stroke="#94a3b8" stroke-dasharray="4 4"/>`;
  pts.forEach((p,i)=>{
    const rad=8+22*Math.sqrt(p.h/maxH);
    const col=COLORS[i%COLORS.length];
    s+=`<g><title>${esc(p.t)}: ${fmt(p.h)} ساعت · ${actLabel(p.n||0)} (ارزش ${p.x} · تلاش ${p.y})</title>`;
    s+=`<circle cx="${X(p.x)}" cy="${Y(p.y)}" r="${rad}" fill="${col}" fill-opacity=".68" stroke="#ffffff" stroke-width="1.5"/>`;
    s+=`<circle cx="${X(p.x)}" cy="${Y(p.y)}" r="${rad}" fill="none" stroke="${col}" stroke-width="1.2"/>`;
    if(p.h>=maxH*0.08) s+=`<text x="${X(p.x)}" y="${Y(p.y)+3.5}" text-anchor="middle" font-size="9.5" fill="#fff" font-weight="700" style="text-shadow:0 1px 2px rgba(15,23,42,.55)">${fmt(p.h)}</text>`;
    s+=`</g>`;
  });
  s+=`<text x="${(padL+W-padR)/2}" y="${H-6}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#334155">Value Score (ارزش) →</text>`;
  s+=`<text x="${padL}" y="14" text-anchor="start" font-size="11.5" font-weight="700" fill="#334155">↑ Effort (تلاش)</text>`;
  return s+'</svg>';
}

/* ================= رندر داشبورد ================= */
function renderSelectableChart(id,rows,options={}){
  $(`#${id}`).innerHTML=selectableChartMarkup($(`#${id}View`).value,rows,options);
}

function selectableChartMarkup(selected,rows,options={}){
  const {unit=' ساعت',vertical=false,axisUnit='نفرساعت',colors,bubbleRows,barOptions={},pieOptions={}}=options;
  let html;
  if(selected==='bubble'){
    html=bubbles(bubbleRows);
  }else if(selected==='pie'){
    const visible=rows.filter(row=>row.v!=null).map(row=>({
      ...row,t:row.t2?`${row.t} ${row.t2}`:row.t
    }));
    html=donut(visible,{unit,colors,...pieOptions});
  }else if(vertical){
    html=vbar(rows,{unit:axisUnit,...barOptions});
  }else{
    const colored=colors?rows.map((row,i)=>({...row,c:colors[i%colors.length]})):rows;
    html=hbar(colored,{unit,...barOptions});
  }
  return html;
}

function monthlyValueEffort(logs,periods){
  const totals=new Map();
  for(const log of logs){
    const value=Number(log.document_value??log.activity?.value_score);
    const effort=Number(log.document_effort??log.activity?.effort_score);
    const count=countOf(log);
    if(!Number.isFinite(value)||value<=0||!Number.isFinite(effort)||effort<=0||count<=0) continue;
    const key=periodKey(log);
    const row=totals.get(key)||{value:0,effort:0};
    row.value+=value*count;
    row.effort+=effort*count;
    totals.set(key,row);
  }
  return periods.map(key=>{
    const total=totals.get(key);
    return {key,value:total?.value??null,effort:total?.effort??null,
      ratio:total?.effort>0?total.value/total.effort:null};
  });
}

function valueEffortChart(data,selectedMonth,demo){
  if(!data.some(row=>row.value!==null)) return emptyBox('برای محدودهٔ انتخاب‌شده فعالیت امتیازدار وجود ندارد.');
  const ratioFormat=new Intl.NumberFormat('fa-IR',{maximumFractionDigits:3});
  const yearFormat=new Intl.NumberFormat('fa-IR',{useGrouping:false});
  const series=[
    {key:'value',label:'مجموع Value',color:'#168377',format:faN},
    {key:'effort',label:'مجموع Effort',color:'#375f86',format:faN},
    {key:'ratio',label:'Value ÷ Effort',color:'#ae681e',format:value=>ratioFormat.format(value)}
  ];
  const upper=(max,minimum)=>Math.max(minimum,max<=4?Math.ceil(max*4)/4:Math.ceil(max/4)*4);
  const scoreMax=upper(Math.max(...data.map(row=>Math.max(row.value??0,row.effort??0))),1);
  const ratioMax=upper(Math.max(...data.map(row=>row.ratio??0)),1);
  const left=65,right=60,width=Math.max(520,data.length*140+left+right);
  const top=34,bottom=225,height=285;
  const step=(width-left-right)/data.length;
  const barWidth=34, gap=8;
  const legend=series.map(({label,color})=>`<span><i aria-hidden="true" style="background:${color}"></i>${label}</span>`).join('');
  const grid=Array.from({length:5},(_,index)=>{
    const part=index/4, y=bottom-(bottom-top)*part;
    return `<line x1="${left}" x2="${width-right}" y1="${y}" y2="${y}" stroke="#dce7e6"/>`+
      `<text x="${left-9}" y="${y+4}" text-anchor="end">${faN(scoreMax*part)}</text>`+
      `<text x="${width-right+9}" y="${y+4}" text-anchor="start" fill="#8b4a12">${ratioFormat.format(ratioMax*part)}</text>`;
  }).join('');
  const columns=data.map((row,index)=>{
    const center=left+(index+0.5)*step;
    const month=FA_MONTHS[row.key%100-1], year=yearFormat.format(Math.floor(row.key/100));
    const monthInfo=demo?`${year} · ${demoPeriodLabel(row.key)}`:year;
    const bars=series.map(({key,label,color,format},i)=>{
      const value=row[key];
      if(value===null) return '';
      const limit=key==='ratio'?ratioMax:scoreMax;
      const h=(bottom-top)*value/limit;
      const x=center+(i-1)*(barWidth+gap)-barWidth/2;
      const y=bottom-h;
      return `<rect x="${x}" y="${y}" width="${barWidth}" height="${h}" rx="3" fill="${color}">`+
        `<title>${month} ${year} · ${label}: ${format(value)}</title></rect>`+
        `<text x="${x+barWidth/2}" y="${y-5}" text-anchor="middle" class="ve-bar-label">${format(value)}</text>`;
    }).join('');
    const missing=row.value===null?`<text x="${center}" y="${bottom-12}" text-anchor="middle">بدون داده</text>`:'';
    const marked=row.key===selectedMonth?' class="ve-selected-month"':'';
    return `<g>${bars}${missing}<text x="${center}" y="${bottom+21}" text-anchor="middle"${marked}>${month}</text>`+
      `<text x="${center}" y="${bottom+38}" text-anchor="middle" direction="rtl">${monthInfo}</text></g>`;
  }).join('');
  const description=data.map(row=>{
    const period=`${FA_MONTHS[row.key%100-1]} ${yearFormat.format(Math.floor(row.key/100))}`;
    return row.value===null?`${period}: بدون داده`:`${period}: ${series.map(metric=>`${metric.label} ${metric.format(row[metric.key])}`).join('، ')}`;
  }).join('؛ ');
  return `<div class="ve-trend-legend">${legend}</div><div class="ve-trend-scroll" tabindex="0" aria-label="پیمایش نمودار ماهانه">`+
    `<svg class="ve-trend-svg" viewBox="0 0 ${width} ${height}" style="min-width:${width}px" direction="ltr" role="img" aria-label="روند ماهانهٔ Value و Effort">`+
    `<desc>${esc(description)}</desc><text x="${left}" y="14" text-anchor="start">مجموع امتیازها</text>`+
    `<text x="${width-right}" y="14" text-anchor="end" fill="#8b4a12">نسبت</text>${grid}${columns}</svg></div>`;
}

function render(){
  updateDemoUi();
  updateScopeNote();
  const data=dashboardData();
  const logs=filtered(true);
  const allMonth=filtered(false);         // برای روند (همه ماه‌ها با فیلتر نفر/دپارتمان)
  const y=Math.floor(state.month/100), m=state.month%100;

  // ---- KPI ----
  const {hours,count:events}=tally(logs);
  const docs=logs.reduce((a,l)=>a+Number(l.doc_count),0);
  const people=new Set(logs.map(l=>l.employee&&l.employee.id)).size;
  // ماه قبل
  let py=y, pm=m-1; if(pm<1){pm=12;py=y-1;}
  const prev=tally(allMonth.filter(l=>l.period_year===py&&l.period_month===pm));
  const prevH=prev.hours;
  const mom=prevH? (hours-prevH)/prevH*100 : null;
  const rk=roster();
  const eligible=new Set(rk.map(p=>p.id));
  const subm=data.submissions.filter(s=>s.period_year===y&&s.period_month===m&&s.status==='submitted')
              .filter(s=>eligible.has(s.employee_id));
  const subPct=rk.length? Math.round(subm.length/rk.length*100):0;

  documentReviewMatrix.renderAdminTotals(logs);
  $('#kpiHours').textContent=fmt(hours);
  $('#kpiHoursC').textContent=actLabel(events);
  $('#kpiHoursD').innerHTML= prevH? `<span class="${mom>=0?'up':'down'}">${mom>=0?'▲':'▼'} ${fmt(Math.abs(mom))}%</span> <span style="color:var(--muted)">ماه قبل: ${fmt(prevH)} نفرساعت · ${actLabel(prev.count)}</span>` : '<span style="color:var(--muted)">ماه قبل: —</span>';
  $('#kpiMom').textContent= mom===null? '—' : (mom>=0?'+':'')+fmt(mom)+'%';
  $('#kpiMom').style.color= mom===null? '' : (mom>=0?'#059669':'#dc2626');
  $('#kpiMomD').textContent= mom===null? 'ماه قبل داده‌ای ندارد' : `${FA_MONTHS[pm-1]} ${py}${state.demo?' ('+demoPeriodLabel(py*100+pm)+')':''}: ${fmt(prevH)} نفرساعت · ${actLabel(prev.count)}`;
  $('#kpiPeople').textContent=fmt(people);
  $('#kpiPeopleD').textContent=`از ${rk.length} نفر کل دپارتمان(ها) · ${actLabel(events)} در این ماه`;
  $('#kpiDocs').textContent=fmt(docs);
  $('#kpiDocsD').textContent=`میانگین ${people? fmt(hours/people):'—'} ساعت به ازای هر نفر فعال · ${fmt(events?hours/events:0)} ساعت/فعالیت`;
  $('#kpiSub').textContent=subPct+'%';
  $('#kpiSubD').textContent=`${subm.length} از ${rk.length} نفر گزارش داده‌اند`;

  // ---- روند ماهانه ----
  const byM={};
  allMonth.forEach(l=>{const k=l.period_year*100+l.period_month; if(!byM[k]) byM[k]={hours:0,count:0}; byM[k].hours+=Number(l.hours)||0; byM[k].count+=countOf(l);});
  const trend=(state.demo?DEMO_MONTHS:Object.keys(byM).sort().map(Number)).map(k=>({t:FA_MONTHS[k%100-1], t2:state.demo?demoPeriodLabel(k):Math.floor(k/100),
    v:(byM[k]||{}).hours||0, n:(byM[k]||{}).count||0, c:state.demo&&k!==140506?(k===state.month?'#ac5d06':'#cf8b35'):(k===state.month||state.demo?'#1d5bd8':'#9db8ec')}));
  if(!officialManagement()) renderSelectableChart('chTrend',trend,{vertical:true});

  // ---- گزارش‌دهی ----
  const submitted=subm.length, missing=Math.max(rk.length-subm.length,0);
  renderSelectableChart('chSub',[
    {t:'گزارش داده‌اند',v:submitted},
    {t:'گزارش نداده‌اند',v:missing},
  ],{unit:' نفر',colors:['#10b981','#f43f5e'],
    pieOptions:{center:subPct,centerSuffix:'%',centerLabel:'درصد گزارش‌دهی'}});

  // ---- دپارتمان‌ها ----
  const deptGroups=new Map();
  const deptRow=name=>{
    if(!deptGroups.has(name)) deptGroups.set(name,{t:name,v:0,n:0,capacity:0});
    return deptGroups.get(name);
  };
  rk.forEach(person=>{deptRow(person.department.name_fa).capacity+=180;});
  logs.forEach(log=>{
    const row=deptRow(log.employee?.department.name_fa||'—');
    row.v+=Number(log.hours)||0;
    row.n+=countOf(log);
  });
  const deptData=[...deptGroups.values()].sort((a,b)=>b.v-a.v);
  $('#chDept').innerHTML=departmentCapacityChart(deptData,{
    period:`${FA_MONTHS[m-1]} ${y}${state.demo?' · '+demoPeriodLabel(state.month):''}`,
    hoursLabel:officialManagement()?'نفرساعت نهایی':'نفرساعت ثبت‌شده'
  });

  // ---- Value-Effort ----
  const vePeriods=state.demo?DEMO_MONTHS:[...new Set([...data.logs,...data.submissions].map(periodKey))].sort((a,b)=>a-b);
  $('#chVEMonthly').innerHTML=valueEffortChart(monthlyValueEffort(allMonth,vePeriods),state.month,state.demo);
  const veAgg={};
  logs.forEach(l=>{ if(!l.activity) return;
    const deptId=l.employee?.department?.id||'',deptName=l.employee?.department?.name_fa||'';
    const effort=l.document_effort??l.activity.effort_score,value=l.document_value??l.activity.value_score;
    const k=[l.activity_id||l.activity.id,l.activity.general_fa,l.activity.specific_title||'',deptId,effort,value].join('||');
    if(!veAgg[k]) veAgg[k]={x:Number(value), y:Number(effort),
      h:0, n:0, t:(l.activity.specific_title||l.activity.general_fa)+(['admin','management'].includes(state.role)&&deptName?` · ${deptName}`:'')};
    veAgg[k].h+=Number(l.hours); veAgg[k].n+=countOf(l);
  });
  const points=Object.values(veAgg);
  const groups=renderPriorities(points,hours);
  renderSelectableChart('chVE',groups.filter(q=>q.count).map(q=>({t:q.t,v:q.hours,n:q.events})),
    {bubbleRows:points,colors:['#138277','#1d5bd8','#ad7228','#64748b'],barOptions:{labelW:220}});
  const portfolio=portfolioForScope(); renderPortfolio(portfolio);

  // ---- فعالیت‌ها ----
  const actAgg={};
  logs.forEach(l=>{ if(!l.activity) return;
    const k=(l.activity.specific_title||l.activity.general_fa);
    if(!actAgg[k]) actAgg[k]={hours:0,count:0};
    actAgg[k].hours+=Number(l.hours)||0; actAgg[k].count+=countOf(l);
  });
  const actRows=Object.entries(actAgg).sort((a,b)=>b[1].hours-a[1].hours).slice(0,12)
    .map(([t,a])=>({t,v:a.hours,n:a.count}));
  renderSelectableChart('chAct',actRows,{barOptions:{rowH:34}});

  // ---- ذینفعان ----
  const stkAgg={};
  logs.forEach(l=>{ const k=l.stakeholder? l.stakeholder.name_fa:'(بدون ذینفع)';
    if(!stkAgg[k]) stkAgg[k]={hours:0,count:0};
    stkAgg[k].hours+=Number(l.hours)||0; stkAgg[k].count+=countOf(l); });
  const stkRows=Object.entries(stkAgg).sort((a,b)=>b[1].hours-a[1].hours).slice(0,12)
    .map(([t,a])=>({t,v:a.hours,n:a.count}));
  renderSelectableChart('chStk',stkRows,{barOptions:{rowH:34,labelW:250}});

  // ---- منابع ----
  const srcAgg={};
  logs.forEach(l=>{ const k=SRC_FA[l.source]||l.source;
    if(!srcAgg[k]) srcAgg[k]={hours:0,count:0};
    srcAgg[k].hours+=Number(l.hours)||0; srcAgg[k].count+=countOf(l); });
  const sourceRows=Object.entries(srcAgg).sort((a,b)=>b[1].hours-a[1].hours)
    .map(([t,a])=>({t,v:a.hours,n:a.count}));
  renderSelectableChart('chSrc',sourceRows,{pieOptions:{source:true,centerLabel:'نفرساعت'}});

  printMetrics={hours,events,prevH,prevCount:prev.count,docs,people,mom,submitted,
    eligible:rk.length,subPct,deptData,groups,portfolio,ve:Object.values(veAgg),act:actRows,stk:stkRows};

  renderManagement();
  if(['admin','head'].includes(state.role)&&!state.demo) renderTable(logs);
  if(state.role==='admin') renderMyRows();
}

const QUADRANTS=[
  {t:'ارزش بالا · تلاش پایین',action:'گزینهٔ اول برای تسریع یا گسترش',match:(v,e)=>v>=5&&e<=5},
  {t:'ارزش بالا · تلاش بالا',action:'برای ظرفیت و گلوگاه‌ها برنامه‌ریزی شود',match:(v,e)=>v>=5&&e>=6},
  {t:'ارزش پایین · تلاش بالا',action:'نامزد ساده‌سازی یا بازبینی فرایند',match:(v,e)=>v<=4&&e>=6},
  {t:'ارزش پایین · تلاش پایین',action:'استانداردسازی یا تجمیع بررسی شود',match:(v,e)=>v<=4&&e<=5},
];
const percent=(a,b)=>b>0?100*a/b:0;
const sumHours=rows=>rows.reduce((sum,r)=>sum+Number(r.hours),0);
const descending=m=>[...m.values()].sort((a,b)=>b.hours-a.hours||a.name.localeCompare(b.name,'fa'));
const faNum=new Intl.NumberFormat('fa-IR',{maximumFractionDigits:2});
const faN=n=>faNum.format(n);
const asciiDigits=s=>s.replace(/[۰-۹٠-٩]/g,c=>String('۰۱۲۳۴۵۶۷۸۹'.includes(c)?'۰۱۲۳۴۵۶۷۸۹'.indexOf(c):'٠١٢٣٤٥٦٧٨٩'.indexOf(c)));

/* ================= شمارش فعالیت‌ها در کنار نفرساعت ================= */
/* هر ردیف گزارش (activity_log) یک فعالیت ثبت‌شده است؛ ردیف‌های خام جدول ادمین هر رویداد را جدا دارند. */
const isEventRow=l=>l.event_count!=null;
const countOf=r=>isEventRow(r)?Number(r.event_count)||0:1;
function tally(rows){
  let hours=0,count=0;
  for(const r of rows){ hours+=Number(r.hours)||0; count+=countOf(r); }
  return {hours,count};
}
/* متن کنار نفرساعت: «۸۴ فعالیت» */
const actLabel=n=>`${faN(n)} فعالیت`;

function renderPriorities(items,hours,target=$('#priorityGrid')){
  const groups=QUADRANTS.map(q=>{
    const group=items.filter(p=>p.x>=1&&p.x<=10&&p.y>=1&&p.y<=10&&q.match(p.x,p.y)).sort((a,b)=>b.h-a.h);
    return {...q,count:group.length,hours:group.reduce((s,p)=>s+p.h,0),
      events:group.reduce((s,p)=>s+(p.n||0),0),leading:group.find(p=>p.h>0)?.t};
  });
  target.innerHTML=groups.map(q=>`<div class="priority-tile"><strong>${esc(q.t)}</strong><div class="measure">${faN(q.hours)} ساعت · ${faN(percent(q.hours,hours))}٪</div><div class="measure-count">${faN(q.events)} فعالیت · ${faN(q.count)} گروه فعالیت</div><small>${esc(q.action)}</small>${q.leading?`<small>بیشترین بار: ${esc(q.leading)}</small>`:''}</div>`).join('');
  return groups;
}

function portfolioForScope(){
  const items=officialManagement()?filtered(true).map(log=>({
    period_year:log.period_year,period_month:log.period_month,employee_id:log.employee.id,
    department:log.employee.department.name_fa,project_id:log.project_id,project:log.project?.name_fa,
    project_code:log.project?.contract_no,stakeholder_id:log.stakeholder_id,
    stakeholder:log.stakeholder?.name_fa,hours:log.hours,event_count:log.event_count,doc_count:log.doc_count
  })):dashboardData().projectLoad;
  if(!Array.isArray(items)) return null;
  const rows=items.filter(x=>x.period_year*100+x.period_month===state.month&&(!state.dept||x.department===state.dept)&&(!state.person||String(x.employee_id)===state.person));
  const project=new Map(),stakeholder=new Map();
  const add=(map,id,name,row,code)=>{
    if(!map.has(id)) map.set(id,{id,name,hours:0,events:0,docs:0,units:new Map(),code});
    const group=map.get(id), dept=row.department;
    if(!group.units.has(dept)) group.units.set(dept,{hours:0,events:0,docs:0});
    for(const total of [group,group.units.get(dept)]){
      total.hours+=Number(row.hours)||0;
      total.events+=countOf(row);
      total.docs+=Number(row.doc_count)||0;
    }
  };
  let unassigned=0, unassignedStake=0;
  for(const r of rows){
    const h=Number(r.hours); if(r.project_id==null) unassigned+=h;
    if(r.stakeholder_id==null) unassignedStake+=h;
    add(project,r.project_id,r.project||'بدون پروژه',r,r.project_code);
    add(stakeholder,r.stakeholder_id,r.stakeholder||'بدون ذینفع',r);
  }
  return {project:descending(project),stakeholder:descending(stakeholder),unassigned,unassignedStake,hours:sumHours(rows),events:tally(rows).count};
}
function renderPortfolio(p=portfolioForScope()){
  renderManagementProject(p);
  if(!p){ $('#portfolioSummary').textContent='';$('#portfolioTable').innerHTML=emptyBox('تحلیل بار کاری فعلاً در دسترس نیست.');return; }
  const project=$('#portfolioBy').value==='project',unassigned=project?p.unassigned:p.unassignedStake;
  $('#portfolioSummary').innerHTML=`<span>کل بار: <b>${faN(p.hours)}</b> ساعت · <b>${actLabel(p.events)}</b></span><span>${project?'بدون پروژه':'بدون ذینفع'}: <b>${faN(unassigned)}</b> ساعت (${faN(percent(unassigned,p.hours))}٪)</span><span>نمایش حداکثر ۱۰ مورد بر اساس نفرساعت</span>`;
  const rows=(project?p.project:p.stakeholder).slice(0,10);
  if(!rows.length){$('#portfolioTable').innerHTML=emptyBox('در این محدوده داده‌ای ثبت نشده است.');return;}
  const seg=r=>[...r.units.entries()].sort((a,b)=>b[1].hours-a[1].hours).slice(0,3).map(([d,total])=>`${esc(d)}: ${faN(total.hours)}`).join('، ');
  $('#portfolioTable').innerHTML=`<table><thead><tr><th>${project?'پروژه':'ذینفع'}</th><th>نفرساعت</th><th>تعداد فعالیت</th><th>سهم از کل</th><th>واحدهای دارای بیشترین بار (تا ۳ واحد)</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(r.name)}${r.code?` <span class="hint" dir="auto">(${esc(r.code)})</span>`:''}</td><td>${faN(r.hours)}</td><td>${faN(r.events)}</td><td>${faN(percent(r.hours,p.hours))}٪</td><td>${seg(r)}</td></tr>`).join('')}</tbody></table>`;
}

let managementReport=null;
function managementSummary(data, month, department, person){
  const staff=data.personnel.filter(p=>(!department||p.department.name_fa===department)&&(!person||String(p.id)===person));
  const previousMonth=periodOffset(month,-1);
  const members=new Map(staff.map(p=>[p.id,p]));
  const teams=new Map();
  const months=new Map();
  const bucket=()=>({hours:0,events:0,docs:0,submitted:new Set()});
  const getMonth=key=>{
    if(!months.has(key)) months.set(key,bucket());
    return months.get(key);
  };
  const getTeam=p=>{
    const name=p.department.name_fa;
    if(!teams.has(name)) teams.set(name,{name,active:0,current:bucket(),previous:bucket()});
    return teams.get(name);
  };
  const addLog=(total,log)=>{
    total.hours+=Number(log.hours)||0;
    total.events+=countOf(log);
    total.docs+=Number(log.doc_count)||0;
  };
  let latestSubmission=0;
  for(const p of staff) if(p.active) getTeam(p).active++;
  for(const submission of data.submissions){
    const p=members.get(submission.employee_id);
    if(!p||submission.status!=='submitted') continue;
    const key=periodKey(submission);
    getMonth(key).submitted.add(p.id);
    if(key===month){
      getTeam(p).current.submitted.add(p.id);
      const submittedAt=Date.parse(submission.submitted_at);
      if(Number.isFinite(submittedAt)) latestSubmission=Math.max(latestSubmission,submittedAt);
    }else if(key===previousMonth) getTeam(p).previous.submitted.add(p.id);
  }
  for(const log of data.logs){
    const p=members.get(log.employee?.id);
    if(!p) continue;
    const key=periodKey(log);
    const total=getMonth(key);
    if(!total.submitted.has(p.id)) continue;
    addLog(total,log);
    if(key===month) addLog(getTeam(p).current,log);
    else if(key===previousMonth) addLog(getTeam(p).previous,log);
  }
  const measure=(total, roster)=>{
    const submitted=total.submitted.size;
    const eligible=roster+Array.from(total.submitted).filter(id=>!members.get(id)?.active).length;
    return {
      hours:total.hours,events:total.events,docs:total.docs,submitted,eligible,
      coverage:eligible?Math.round(100*submitted/eligible):null,
      status:!submitted?'بدون گزارش نهایی':submitted<eligible?'پوشش ناقص':'پوشش کامل'
    };
  };
  const roster=staff.filter(p=>p.active).length;
  const current=measure(getMonth(month),roster);
  const previous=measure(getMonth(previousMonth),roster);
  const units=Array.from(teams.values(),team=>({
    name:team.name,current:measure(team.current,team.active),previous:measure(team.previous,team.active),
  })).sort((a,b)=>b.current.hours-a.current.hours||a.name.localeCompare(b.name,'fa'));
  const trend=monthRange(month,12).map(key=>({key,...measure(getMonth(key),roster)}));
  return {current,previous,units,trend,latestSubmission};
}

function managementDelta(current,previous,key){
  if(key==='coverage') return current.coverage==null||previous.coverage==null?null:current.coverage-previous.coverage;
  if(!current.submitted||!previous.submitted||!previous[key]) return null;
  return Math.round(10000*(current[key]-previous[key])/previous[key])/100;
}

function managementChange(current, previous, key){
  const delta=managementDelta(current,previous,key);
  if(delta==null) return '—';
  const suffix=key==='coverage'?' واحد درصد':'٪';
  return `${delta>0?'+':''}${faN(delta)}${suffix}`;
}

function managementActions(report, portfolio, lowValue){
  const followups=report.units.filter(u=>u.current.eligible>u.current.submitted)
    .sort((a,b)=>(b.current.eligible-b.current.submitted)-(a.current.eligible-a.current.submitted))
    .map(u=>({topic:'تکمیل گزارش‌های ماه',scope:u.name,dept:u.name,
      reason:`${faN(u.current.eligible-u.current.submitted)} گزارش نهایی دریافت نشده`,
      owner:'رئیس دپارتمان',status:u.current.status}));
  if(portfolio?.unassigned>0) followups.push({
    topic:'تکمیل اطلاعات پروژه',scope:'پروژه‌های ثبت‌نشده',
    reason:`${faN(portfolio.unassigned)} نفرساعت بدون پروژه`,owner:'مسئول ثبت گزارش',status:'نیازمند بررسی'
  });
  if(lowValue?.hours>0) followups.push({
    topic:'بازبینی فرایند فعالیت‌ها',scope:lowValue.leading||'ارزش پایین و تلاش بالا',
    reason:`${faN(lowValue.hours)} نفرساعت · ${faN(percent(lowValue.hours,report.current.hours))}٪ از کل`,
    owner:'مدیریت و رؤسای دپارتمان',status:'پیشنهاد بررسی'
  });
  return followups;
}

function managementKpis(report){
  const {current,previous}=report;
  const labels={hours:'نفرساعت نهایی',events:'تعداد فعالیت',docs:'مدرک / موضوع بررسی‌شده',coverage:'پوشش گزارش‌دهی'};
  return Object.entries(labels).map(([key,name])=>({
    name,
    value:key==='coverage'?(current.coverage==null?'—':`${faN(current.coverage)}٪`):(current.submitted?faN(current[key]):'—'),
    detail:managementChange(current,previous,key),
    delta:managementDelta(current,previous,key)
  }));
}

function managementTable(headers, rows, empty){
  if(!rows.length) return emptyBox(empty);
  return `<table tabindex="-1"><thead><tr>${headers.map(label=>`<th scope="col">${esc(label)}</th>`).join('')}</tr></thead><tbody>${rows.map(cells=>`<tr>${cells.map(cell=>`<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}

function managementUnitsTable(report, limit=report.units.length){
  const rows=report.units.slice(0,limit).map(({name,current,previous})=>[
    esc(name),faN(current.eligible),faN(current.submitted),
    current.submitted?faN(current.hours):'—',current.submitted?faN(current.events):'—',
    esc(managementChange(current,previous,'hours')),esc(current.status)
  ]);
  return managementTable(['واحد','مشمول*','نهایی','نفرساعت','فعالیت','تغییر نفرساعت','پوشش'],rows,'واحدی در این محدوده وجود ندارد.');
}

function managementActionsTable(actions, interactive){
  const rows=actions.map(action=>[
    esc(action.topic),
    interactive&&action.dept?`<button type="button" class="management-action" data-management-dept="${esc(action.dept)}">${esc(action.scope)}</button>`:esc(action.scope),
    esc(action.reason),esc(action.owner),
    interactive?`<span class="management-action-status">${esc(action.status)}</span>`:esc(action.status)
  ]);
  return managementTable(['موضوع','واحد / دامنه','علت','نقش پیگیر','وضعیت'],rows,'موردی برای پیگیری در این محدوده شناسایی نشد.');
}

function managementMonthText(){
  const year=Math.floor(state.month/100), month=state.month%100;
  return `${FA_MONTHS[month-1]} ${year.toLocaleString('fa-IR',{useGrouping:false})}`;
}

function managementUpdateText(report){
  const date=new Intl.DateTimeFormat('fa-IR-u-ca-persian',
    {dateStyle:'short',timeStyle:'short',timeZone:'Asia/Tehran'});
  return report.latestSubmission?`آخرین ارسال نهایی ${date.format(report.latestSubmission)}`:
    state.loadedAt?`زمان بازیابی ${date.format(state.loadedAt)}`:'';
}

function managementPeriodText(report){
  return [managementMonthText(),'گزارش‌های نهایی',managementUpdateText(report)].filter(Boolean).join(' · ');
}

function renderManagement(){
  const show=officialManagement();
  $('#tab-dash').dataset.management=String(show);
  $('#managementOverview').hidden=!show;
  $('#managementHero').hidden=!show||state.tab!=='dash';
  $('#kpis').hidden=show;
  const details=$('#valueEffortDetails');
  if(details.dataset.management!==String(show)){
    details.open=!show;
    details.dataset.management=String(show);
  }
  if(!show) {managementReport=null;return;}
  const report=managementSummary(state,state.month,state.dept,state.person);
  const actions=managementActions(report,printMetrics.portfolio,printMetrics.groups[2]);
  managementReport={report,actions};
  $('#managementMonth').textContent=managementMonthText();
  $('#managementPeriod').textContent=managementUpdateText(report);
  const {submitted,eligible}=report.current;
  $('#managementCoverage').textContent=`${faN(submitted)} گزارش نهایی از ${faN(eligible)} نفر مشمول*`;
  $('#managementKpis').innerHTML=managementKpis(report).map(kpi=>{
    const direction=kpi.delta>0?'up':kpi.delta<0?'down':'flat';
    const arrow=kpi.delta>0?'↑':kpi.delta<0?'↓':'';
    return `<div class="kpi"><div class="kpi-l">${esc(kpi.name)}</div><div class="kpi-v">${esc(kpi.value)}</div>`+
      `<div class="kpi-d">ماه قبل <span class="management-delta" data-trend="${direction}">`+
      `<span aria-hidden="true">${arrow}</span> ${esc(kpi.detail)}</span></div></div>`;
  }).join('');
  const actionCount=$('#managementActionCount');
  actionCount.hidden=!actions.length;
  actionCount.textContent=`${faN(actions.length)} مورد`;
  $('#managementActions').innerHTML=managementActionsTable(actions,true);
  $('#managementUnits').innerHTML=managementUnitsTable(report)+
    '<p class="hint">* مخرج از فهرست فعال فعلی و گزارش‌دهندگان نهایی همان دوره محاسبه می‌شود. آمار تاریخی با تغییر فهرست پرسنل قابل تغییر است.</p>';
  const series=report.trend.map(m=>({
    t:FA_MONTHS[m.key%100-1],t2:faN(Math.floor(m.key/100)),
    c:m.status==='پوشش کامل'?'#1d5bd8':'#ac5d06',month:m
  }));
  const monthly=key=>series.map(d=>({...d,v:d.month.submitted?d.month[key]:null}));
  renderSelectableChart('managementHoursTrend',monthly('hours'),{vertical:true,barOptions:{w:670}});
  renderSelectableChart('managementEventsTrend',monthly('events'),
    {vertical:true,unit:' فعالیت',axisUnit:'فعالیت',barOptions:{w:670}});
  $('#managementTrend').innerHTML=
    `<div class="management-months">${series.map(d=>`<span>${esc(d.t)}<small>${esc(d.month.status)}</small></span>`).join('')}</div>`;
}

function renderManagementProject(portfolio){
  const show=officialManagement();
  $('#portfolioTitle').textContent=show?'بار پروژه‌ها و ذی‌نفعان':'تمرکز بار کاری';
  const select=$('#managementProject'), panel=$('#managementProjectSection');
  panel.hidden=!show;
  if(!show) return;
  const projectRows=portfolio?.project.filter(project=>project.id!=null)||[];
  const selected=projectRows.find(project=>String(project.id)===select.value)||projectRows[0];
  fillSelect('#managementProject',projectRows.map(project=>({
    v:project.id,t:project.code?`${project.name} (${project.code})`:project.name
  })),selected?.id||'');
  const rows=selected?Array.from(selected.units).sort((a,b)=>b[1].hours-a[1].hours)
    .map(([name,unit])=>[esc(name),faN(unit.hours),faN(unit.events),faN(unit.docs)]):[];
  if(selected) rows.push(['جمع پروژه',faN(selected.hours),faN(selected.events),faN(selected.docs)]);
  select.disabled=!selected;
  $('#managementProjectTable').innerHTML=managementTable(['واحد','نفرساعت','فعالیت','مدرک / موضوع'],
    rows,'در این محدوده، فعالیتی با پروژهٔ مشخص ثبت نشده است.');
}

function printManagement(target){
  if(!managementReport) return;
  const {report,actions}=managementReport;
  const subject=state.person?state.personnel.find(p=>String(p.id)===state.person)?.name_en:null;
  const unitsShown=8;
  const date=new Intl.DateTimeFormat('fa-IR-u-ca-persian',{timeZone:'Asia/Tehran'}).format(new Date());
  target.innerHTML=`<div class="management-print"><header><h1>گزارش ماهانهٔ مدیریت معاونت مهندسی</h1>
    <p class="print-meta">${esc(managementPeriodText(report))} · تهیه ${esc(date)}</p>
    <p class="print-meta">واحد ${esc(state.dept||'همه')} · کارشناس ${esc(subject||'همه')} · پوشش ${faN(report.current.submitted)} از ${faN(report.current.eligible)} نفر*</p></header>
    <section class="print-kpis">${managementKpis(report).map(kpi=>`<div><strong>${esc(kpi.value)}</strong>${esc(kpi.name)}<br>ماه قبل · ${esc(kpi.detail)}</div>`).join('')}</section>
    <section><h2>موارد نیازمند پیگیری</h2>${managementActionsTable(actions.slice(0,3),false)}
    ${actions.length>3?`<small>${faN(actions.length-3)} مورد دیگر در داشبورد قابل مشاهده است.</small>`:''}</section>
    <section><h2>مقایسهٔ واحدها</h2>${managementUnitsTable(report,unitsShown)}
    ${report.units.length>unitsShown?`<small>نمایش ${faN(unitsShown)} واحد از ${faN(report.units.length)} واحد، به ترتیب نفرساعت.</small>`:''}</section>
    <small>* پوشش با فهرست فعال فعلی و ارسال‌کنندگان نهایی دوره محاسبه شده است.</small>
    </div>`;
  target.dataset.ready='true';
  window.print();
}

let printMetrics=null;
function printReport(){
  if(!['admin','management','head'].includes(state.role)||state.tab!=='dash'||!printMetrics) return;
  const {hours,events,prevH,prevCount,docs,people,mom,submitted,eligible,subPct,deptData,groups,portfolio,ve,act,stk}=printMetrics;
  const p=$('#printReport');
  if(officialManagement()){
    printManagement(p);
    return;
  }
  const noData=!filtered(true).length;
  const person=state.person?dashboardData().personnel.find(x=>String(x.id)===state.person)?.name_en:null;
  const source=state.demo?(state.month===140506?'شهریور واقعی در نمای آزمایشی؛ مقایسهٔ رشد با مرداد ساختگی است.':'دادهٔ ماه انتخابی ساختگی است؛ برای ارزیابی افراد استفاده نشود.'):'داده‌های واقعی';
  const months=$('#fMonth').selectedOptions[0]?.textContent||'—';
  const scopeTxt=state.role==='head'&&Array.isArray(state.deptScope?.departments)?` · محدودهٔ واحد: ${state.deptScope.departments.join('، ')}`:'';
  const pairs=[['نفرساعت',faN(hours)],['تعداد فعالیت',faN(events)],
    ['رشد ماهانه',mom===null?'—':`${faN(mom)}٪`],['افراد دارای فعالیت',faN(people)],
    ['مدرک یا موضوع',faN(docs)],['گزارش‌دهی',eligible?`${faN(subPct)}٪`:'—']];
  const cut=s=>esc(trunc(s,70));
  const list=(rows,name,v,n)=>rows.slice(0,5).map(r=>`<tr><td>${cut(name(r))}</td><td>${faN(v(r))}</td><td>${n?faN(n(r)):'—'}</td></tr>`).join('');
  const table=(title,rows)=>`<section><h2>${title}</h2>${rows?`<table><thead><tr><th>عنوان</th><th>نفرساعت</th><th>تعداد فعالیت</th></tr></thead><tbody>${rows}</tbody></table>`:'<p>داده‌ای برای نمایش نیست.</p>'}</section>`;
  const summary=[];
  if(eligible&&submitted<eligible) summary.push(`${faN(eligible-submitted)} نفر از فهرست فعال در این محدوده گزارش نهایی ندارند.`);
  if(portfolio?.unassigned>0) summary.push(`${faN(portfolio.unassigned)} نفرساعت بدون پروژهٔ مشخص ثبت شده است (${faN(percent(portfolio.unassigned,portfolio.hours))}٪).`);
  const leadingStake=portfolio?.stakeholder.find(r=>r.id!=null&&r.hours>0);
  if(leadingStake) summary.push(`ذینفع با بیشترین بار: ${trunc(leadingStake.name,70)}، ${faN(leadingStake.hours)} نفرساعت در ${actLabel(leadingStake.events)}.`);
  if(groups[2].hours>0) summary.push(`${faN(groups[2].hours)} نفرساعت و ${faN(groups[2].events)} فعالیت در گروه «ارزش پایین، تلاش بالا» است؛ برای بازبینی فرایند بررسی شود.`);
  if(!summary.length) summary.push(noData?'در محدودهٔ انتخابی فعالیتی برای تحلیل وجود ندارد.':'بر اساس شاخص‌های این خلاصه، مورد خاصی برای پیگیری علامت نخورده است.');
  p.innerHTML=`<header><h1>گزارش مدیریتی عملکرد معاونت مهندسی</h1><p class="print-meta">دوره: ${esc(months)} · واحد: ${esc(state.dept||'همه')} · کارشناس: ${esc(person||'همه')}${esc(scopeTxt)}</p><p class="print-meta">نوع داده: ${esc(source)} · تاریخ تهیه: ${esc(new Intl.DateTimeFormat('fa-IR-u-ca-persian').format(new Date()))}</p></header>`+
    (state.demo?'<p class="print-alert">نمای آزمایشی — این گزارش مبنای ارزیابی عملکرد نیست.</p>':'')+
    `<section class="print-kpis">${pairs.map(([k,v])=>`<div><strong>${esc(v)}</strong>${esc(k)}</div>`).join('')}</section>`+
    (prevH?`<p class="print-meta">ماه قبل: ${faN(prevH)} نفرساعت · ${actLabel(prevCount)}</p>`:'')+
    `<section><h2>اولویت ارزش و تلاش</h2><ul>${groups.map(q=>`<li>${esc(q.t)}: ${faN(q.hours)} نفرساعت · ${actLabel(q.events)} (${faN(percent(q.hours,hours))}٪)</li>`).join('')}</ul></section>`+
    `<div class="print-grid">${table('واحدهای دارای بیشترین بار',list(deptData,r=>r.t,r=>r.v,r=>r.n))}${table('پروژه‌های دارای بیشترین بار',list((portfolio?.project||[]).filter(r=>r.id!=null),r=>r.name,r=>r.hours,r=>r.events))}</div>`+
    `<div class="print-grid">${table('فعالیت‌های دارای بیشترین نفرساعت',list(act,r=>r.t,r=>r.v,r=>r.n))}${table('ذینفعان دارای بیشترین نفرساعت',list(stk,r=>r.t,r=>r.v,r=>r.n))}</div>`+
    `<section><h2>موارد قابل پیگیری</h2><ul>${summary.map(t=>`<li>• ${esc(t)}</li>`).join('')}</ul></section><small>گزارش‌های نهایی: ${faN(submitted)} از ${faN(eligible)} نفر فعال.${state.role==='admin'&&!state.demo?' نمای ادمین ممکن است شامل پیش‌نویس‌ها باشد.':''} نفرساعت، حجم کار ثبت‌شده است و به‌تنهایی معیار کیفیت نیست؛ تعداد فعالیت در کنار آن، حجم رخدادهای ثبت‌شده را نشان می‌دهد.</small>`;
  p.dataset.ready='true';
  window.print();
}

/* ================= جدول ================= */
function renderTable(logs){
  const rows=logs.slice(0,300);
  if(!rows.length){ $('#tblWrap').innerHTML=emptyBox('رکوردی با این فیلترها یافت نشد'); return; }
  const readOnly=state.role!=='admin';
  let h=`<table><tr><th>#</th><th>کارشناس</th><th>دپارتمان</th><th>ماه</th><th>منبع</th><th>فعالیت</th>`+
        `<th>ذینفع</th><th>نفرساعت</th><th>تعداد</th>${readOnly?'':'<th>شماره نامه</th><th>تاریخ نامه</th><th>توضیح کنترل کیفیت</th>'}</tr>`;
  rows.forEach((l,i)=>{
    h+=`<tr><td>${i+1}</td><td>${esc(l.employee? l.employee.name_en:'—')}</td>`+
       `<td>${esc(l.employee? l.employee.department.name_fa:'—')}</td>`+
       `<td>${FA_MONTHS[l.period_month-1]} ${l.period_year}</td>`+
       `<td>${esc(SRC_FA[l.source]||l.source)}</td>`+
       `<td>${esc(l.activity? (l.activity.specific_title||l.activity.general_fa):'—')}</td>`+
       `<td>${esc(l.stakeholder? l.stakeholder.name_fa:'—')}</td>`+
       `<td><b>${fmt(l.hours)}</b></td><td>${fmt(l.doc_count)}</td>`+
       (readOnly?'':`<td dir="auto">${esc(letterNumberLabel(l))}</td><td class="ltr">${esc(l.letter_date||'—')}</td><td class="quality-note">${esc(l.quality_reason||'—')}</td>`)+`</tr>`;
  });
  const t=tally(logs);
  h+=`</table><div class="tbl-total"><span>جمع این فیلتر: <b>${faN(t.hours)}</b> نفرساعت · <b>${actLabel(t.count)}</b></span>`+
     `<span>نمایش ${faN(rows.length)} از ${faN(logs.length)} ردیف</span></div>`;
  $('#tblWrap').innerHTML=h;
}

/* ================= فرم ورود ================= */
const REPORT_SOURCES=[
  {"v":"pargar","t":"پرگار (بررسی مدارک)"},
  {"v":"pmis","t":"PMIS (بررسی مدارک)"},
  {"v":"inquiry","t":"استعلام مهندسی"},
  {"v":"meeting_mission_committee","t":"جلسات / مأموریت / کمیته"},
  {"v":"procedure","t":"دستورالعمل"},
  {"v":"gis","t":"فعالیت‌های GIS"},
  {"v":"other","t":"سایر"}
];
const HIDDEN_EXPERT_SOURCES=new Set(['pargar','pmis']);
function fillReportSources(selected=''){
  const isExpert=state.role!=='admin';
  const options=REPORT_SOURCES.filter(option=>!isExpert||!HIDDEN_EXPERT_SOURCES.has(option.v));
  fillSelect('#eSource',[{v:'',t:'انتخاب منبع ثبت'},...options],selected);
  if(selected&&!options.some(option=>option.v===selected)){
    const select=$('#eSource');
    const original=REPORT_SOURCES.find(option=>option.v===selected);
    const legacy=new Option(`${original?.t||selected} · منبع قبلی`,selected);
    legacy.hidden=true;
    legacy.disabled=true;
    select.add(legacy);
    select.value=selected;
  }
}

function sourceActivities(src){
  const g=a=>a.general_fa, s=a=>a.specific_title;
  const rules={
    pargar:a=>g(a)==='طراحی پایه'||['WPS-PQR','QCP-ITP'].includes(g(a)),
    pmis:a=>g(a)==='طراحی پایه'||['WPS-PQR','QCP-ITP'].includes(g(a)),
    inquiry:a=>g(a)==='استعلام مهندسی',
    meeting_mission_committee:a=>['جلسات','کمیته ها','مأموریت'].includes(g(a)),
    procedure:a=>g(a)==='تهیه دستورالعمل',
    gis:a=>['بررسی فنی','آماده','تهیه بانک','پاسخگویی به استعلامات حریم','تهیه نقشه'].some(k=>g(a).includes(k)),
    other:a=>g(a)==='سایر',
  };
  return state.activities.filter(rules[src]||(()=>true));
}
function expertTechnicalInquiryLabel(activity){
  if(state.role!=='admin' && activity?.general_fa==='استعلام مهندسی' && activity.specific_title?.trim()==='استعلام فنی'){
    return 'استعلام فنی / بررسی مدارک فنی';
  }
  return null;
}
function refreshActivities(selected=''){
  const src=$('#eSource').value;
  const list=src?sourceActivities(src):[];
  fillSelect('#eActivity', [{v:'',t:'انتخاب نوع فعالیت'},...list.map(a=>({v:String(a.id),
    t:expertTechnicalInquiryLabel(a) || (a.specific_title? `${a.general_fa} — ${a.specific_title}` : a.general_fa)}))],list.some(a=>String(a.id)===selected)?selected:'');
  updateHint();
}
function currentActivity(){ return state.activities.find(a=>String(a.id)===$('#eActivity').value); }
function activityEffort(a){
  if(state.role==='admin'){
    const person=state.personnel.find(p=>String(p.id)===$('#ePerson').value),deptId=person?.department?.id;
    const score=state.activityScoreMap.find(x=>Number(x.activity_id)===Number(a.id)&&Number(x.department_id)===Number(deptId));
    if(score) return score.effort_score;
  }
  return a.effort_score;
}
function updateHint(){
  const hint=$('#eHint');
  hint.hidden=state.role!=='admin';
  if(hint.hidden){ hint.textContent=''; return; }
  const a=currentActivity(); if(!a) { hint.textContent='—'; return; }
  let t=`💡 Effort: ${activityEffort(a)} · Value: ${a.value_score}`;
  if(a.avg_hours_doc) t+=` · میانگین ${a.avg_hours_doc} ساعت/مدرک`;
  if(a.avg_hours_doc && Number($('#eDocs').value)>0) t+=` → پیشنهاد ${fmt(Number($('#eDocs').value)*Number(a.avg_hours_doc))} نفرساعت`;
  hint.textContent=t;
}
function applySuggestedHours(){
  if(documentReviewMatrix.isDocumentReview()) return;
  const a=currentActivity();
  if(a && a.avg_hours_doc && Number($('#eDocs').value)>0)
    $('#eHours').value=fmt(Number($('#eDocs').value)*Number(a.avg_hours_doc)).replace(/,/g,'');
}

/* تبدیل شمسی → میلادی (الگوریتم نجفی) */
function j2g_exact(Jy,Jm,Jd){
  const jy=Jy+1595;
  let days=-355668+365*jy+Math.floor(jy/33)*8+Math.floor(((jy%33)+3)/4)+Jd;
  days+= Jm<7? (Jm-1)*31 : (Jm-7)*30+186;
  let gy=400*Math.floor(days/146097); days%=146097;
  if(days>36524){ days--; gy+=100*Math.floor(days/36524); days%=36524; if(days>=365)days++; }
  gy+=4*Math.floor(days/1461); days%=1461;
  if(days>365){ gy+=Math.floor((days-1)/365); days=(days-1)%365; }
  let gd=days+1;
  const leap=(gy%4===0&&gy%100!==0)||gy%400===0;
  const mo=[0,31,leap?29:28,31,30,31,30,31,31,30,31,30,31];
  let gm=0;
  for(let i=1;i<13;i++){ if(gd<=mo[i]){gm=i;break;} gd-=mo[i]; }
  return `${String(gy).padStart(4,'0')}-${String(gm).padStart(2,'0')}-${String(gd).padStart(2,'0')}`;
}

let editing=null, reportBusy=false;
const formFields=['#eSource','#eActivity','#eStake','#eProject','#eHours','#eDocs','#eDay','#eMon','#eYearD','#eNotes','#eNoLetterNumber'];
function reportPeriod(){ return {p_employee:Number($('#ePerson').value)||null,p_year:Number($('#eYear').value),p_month:Number($('#eMonth').value)}; }
const deadlineDateFormat=new Intl.DateTimeFormat('fa-IR-u-ca-persian',{dateStyle:'medium',timeStyle:'short',timeZone:'Asia/Tehran'});
let deadlineStatus=null,deadlineRequest=0,deadlineSaving=false,reportSubmitReady=false,lastReportEditLock=false;
function deadlinePeriod(){
  const {p_year,p_month}=reportPeriod();
  return {p_year,p_month};
}

function deadlinePeriodKey(period=deadlinePeriod()){
  return `${period.p_year}/${period.p_month}`;
}

function tehranDeadlineInput(date,time){
  const parts=asciiDigits(date.trim()).match(/^(\d{4})[/.-](\d{1,2})[/.-](\d{1,2})$/);
  const clock=asciiDigits(time).match(/^([01]\d|2[0-3]):[0-5]\d$/);
  if(!parts||!clock) throw new Error('تاریخ شمسی و ساعت تهران را کامل وارد کنید.');
  const [year,month,day]=parts.slice(1).map(Number);
  if(year<1300||year>1500||month<1||month>12||day<1||day>31) throw new Error('تاریخ مهلت معتبر نیست.');
  const iso=j2g_exact(year,month,day);
  if(persianParts(iso).some((part,index)=>part!==[year,month,day][index])) throw new Error('این تاریخ در تقویم شمسی معتبر نیست.');
  return `${iso}T${clock[0]}:00`;
}

function applyReportDeadline(data,key,fillAdmin){
  deadlineStatus={key,cutoff:data.deadline_at?Date.parse(data.deadline_at):null,
    server:Date.parse(data.server_now),received:performance.now(),overrideOpen:data.override_open===true};
  if(fillAdmin&&state.role==='admin'){
    const [day,time]=data.tehran_local?.split('T')||[];
    $('#deadlineDate').value=day?persianParts(day).map(p=>String(p).padStart(2,'0')).join('/'):'';
    $('#deadlineTime').value=time||'';
    $('#deadlineClear').hidden=!day;
  }
  renderReportDeadline();
}

function reportDeadlineState(){
  const matching=deadlineStatus?.key===deadlinePeriodKey()?deadlineStatus:null;
  const remaining=matching?.cutoff==null?null:matching.cutoff-matching.server-(performance.now()-matching.received);
  const expired=remaining!==null&&remaining<=0;
  return {matching,remaining,expired,locked:state.role!=='admin'&&expired&&!matching.overrideOpen};
}

const reportTehranHour = new Intl.DateTimeFormat('en', {timeZone:'Asia/Tehran',hour:'numeric',hourCycle:'h23'});
function renderReportGreeting(remaining){
  const line=$('#reportGreeting');
  const hour=Number(reportTehranHour.format(new Date()));
  const greeting=hour<5||hour>=20?'شب بخیر':hour<12?'صبح بخیر':hour<17?'روز بخیر':'عصر بخیر';
  let message=greeting;
  if(Number.isFinite(remaining)&&remaining>0&&remaining<=86400000){
    const minutes=Math.ceil(remaining/60000);
    const hours=Math.floor(minutes/60), rest=minutes%60;
    const duration=[hours?faN(hours)+' ساعت':'',rest?faN(rest)+' دقیقه':''].filter(Boolean).join(' و ');
    message+=' · '+duration+' تا پایان مهلت';
  }
  if(line.textContent!==message) line.textContent=message;
  line.hidden=false;
}

function renderReportDeadline(){
  if(state.tab!=='form'||!state.tabs.includes('form')) return;
  const {matching,remaining,expired,locked}=reportDeadlineState();
  if(lastReportEditLock!==locked){renderMyRows();return;}
  renderReportGreeting(remaining);
  const summary=$('#deadlineSummary'), timer=$('#deadlineCountdown');
  const message=matching?.error?'دریافت مهلت ممکن نشد. دوباره تلاش می‌شود.':
    !matching?'در حال دریافت مهلت…':
    matching.overrideOpen&&expired?'ویرایش و ارسال این گزارش با مجوز بازگشایی مجاز است.':
    remaining===null?'برای این دوره مهلتی تعیین نشده است.':
    `${expired?'مهلت به پایان رسیده است':'پایان مهلت'} · ${deadlineDateFormat.format(matching.cutoff)} به وقت تهران`;
  if(summary.textContent!==message) summary.textContent=message;
  $('#reportDeadline').dataset.expired=String(expired);
  timer.hidden=remaining===null||expired;
  if(!timer.hidden){
    const seconds=Math.ceil(remaining/1000);
    const values=[Math.floor(seconds/86400),Math.floor(seconds/3600)%24,Math.floor(seconds/60)%60,seconds%60];
    timer.textContent=values.map((value,i)=>`${faN(value)} ${['روز','ساعت','دقیقه','ثانیه'][i]}`).join(' و ');
  }
  $('#eSubmitMonth').disabled=!reportSubmitReady||(state.role!=='admin'&&(!matching||matching.error||locked));
  $('#myRows').querySelectorAll('[data-send]').forEach(button=>button.disabled=reportBusy||(state.role!=='admin'&&(!matching||matching.error||locked)));
}

async function loadReportDeadline(fillAdmin=false){
  if(state.tab!=='form'||!state.tabs.includes('form')) return;
  const period=deadlinePeriod(), key=deadlinePeriodKey(period), scope=state.demoScope;
  if(deadlineStatus?.key!==key){
    deadlineStatus=null;
    if(state.role==='admin'){
      $('#deadlineDate').value='';
      $('#deadlineTime').value='';
      $('#deadlineClear').hidden=true;
      $('#deadlineFeedback').textContent='';
    }
  }
  const request=++deadlineRequest;
  const stillCurrent=()=>scope===state.demoScope&&request===deadlineRequest&&key===deadlinePeriodKey();
  $('#deadlineForm').hidden=state.role!=='admin';
  $('#deadlineSave').disabled=state.role!=='admin'||deadlineSaving||deadlineStatus?.key!==key;
  renderReportDeadline();
  try{
    const data=await rpc('kpi_report_deadline',period);
    if(stillCurrent()) applyReportDeadline(data,key,fillAdmin);
  }catch(e){
    if(stillCurrent()){
      deadlineStatus={key,error:true};
      if(state.role==='admin') $('#deadlineFeedback').textContent=e.message;
      renderReportDeadline();
    }
  }finally{
    if(stillCurrent()) $('#deadlineSave').disabled=deadlineSaving||Boolean(deadlineStatus?.error);
  }
}

let overrideStatus=null, overrideRequest=0;
async function updateDeadlineOverride(open=null){
  const button=$('#deadlineOverride'), message=$('#deadlineOverrideMsg');
  const period=reportPeriod(), enabled=state.role==='admin'&&state.tab==='form'&&Boolean(period.p_employee);
  const request=++overrideRequest;
  const scope=state.demoScope;
  const current=()=>request===overrideRequest&&scope===state.demoScope&&state.tab==='form'&&
    period.p_employee===reportPeriod().p_employee&&period.p_year===reportPeriod().p_year&&period.p_month===reportPeriod().p_month;
  $('#deadlineOverrideControls').hidden=!enabled;
  overrideStatus=null;
  button.disabled=true;
  message.textContent='';
  if(!enabled) return;
  try{
    const result=await rpc('kpi_report_deadline_override',{...period,p_open:open});
    if(!current()) return;
    overrideStatus=result===true;
    button.textContent=overrideStatus?'لغو مهلتِ بازشده':'بازکردن مهلت این کارشناس';
    message.className='msg ok';
    message.textContent=overrideStatus?'مهلت برای یک ارسال باز است.':open===false?'مهلتِ بازشده لغو شد.':'';
    button.disabled=false;
  }catch(e){
    if(current()){
      message.className='msg err';
      message.textContent=e.message;
      if(open!==null){overrideStatus=!open;button.disabled=false;}
    }
  }
}

async function saveReportDeadline(clear=false){
  if(state.role!=='admin'||deadlineSaving) return;
  const feedback=$('#deadlineFeedback');
  let timestamp=null;
  try{
    if(!clear) timestamp=tehranDeadlineInput($('#deadlineDate').value,$('#deadlineTime').value);
  }catch(e){feedback.className='msg err';feedback.textContent=e.message;return;}
  const period=deadlinePeriod(), key=deadlinePeriodKey(period), scope=state.demoScope;
  ++deadlineRequest;
  deadlineSaving=true;
  $('#deadlineSave').disabled=$('#deadlineClear').disabled=true;
  try{
    const data=await rpc('kpi_set_report_deadline',{...period,p_tehran:timestamp});
    if(scope!==state.demoScope||key!==deadlinePeriodKey()) return;
    applyReportDeadline(data,key,true);
    feedback.className='msg ok';
    feedback.textContent=clear?'مهلت این دوره برداشته شد.':'مهلت این دوره ذخیره شد.';
  }catch(e){
    if(scope===state.demoScope&&key===deadlinePeriodKey()){
      feedback.className='msg err';
      feedback.textContent=e.message;
    }
  }finally{
    if(scope===state.demoScope){
      deadlineSaving=false;
      $('#deadlineClear').disabled=false;
      if(key!==deadlinePeriodKey()&&state.tab==='form') loadReportDeadline(true);
      else $('#deadlineSave').disabled=false;
    }
  }
}

function backupPeriodId(year,month){
  return `${year}-${String(month).padStart(2,'0')}`;
}

function backupMonthLabel(year,month){
  return `${FA_MONTHS[month-1]} ${year.toLocaleString('fa-IR',{useGrouping:false})}`;
}

async function downloadMonthlyBackup(format){
  if(state.role!=='admin') return;
  const monthCount=$('#backupMonthCount');
  const controls=[$('#downloadMonthlyBackup'),$('#downloadMonthlyBackupWord')];
  if(monthCount) controls.push(monthCount);
  const feedback=$('#backupFeedback');
  if(controls.some(control=>control.disabled)) return;
  const {p_year,p_month}=deadlinePeriod(), scope=state.demoScope;
  const months=format==='json'&&monthCount?monthCount.valueAsNumber:1;
  const end=p_year*12+p_month-1, start=end-months+1;
  if(!Number.isInteger(months)||months<1||start<1300*12){
    feedback.className='msg err';
    feedback.textContent='تعداد ماه‌ها را به‌صورت عدد صحیح وارد کنید. اولین ماه بازه باید فروردین ۱۳۰۰ یا بعد از آن باشد.';
    return;
  }
  controls.forEach(control=>{control.disabled=true;});
  feedback.className='msg';
  try{
    const rawMonths=[];
    let backup, activityCount=0, submissionCount=0;
    for(let offset=start;offset<=end;offset++){
      const year=Math.floor(offset/12), month=offset%12+1;
      feedback.textContent=`در حال دریافت ماه ${faN(offset-start+1)} از ${faN(months)}…`;
      const raw=await rpc('kpi_monthly_backup',{p_year:year,p_month:month});
      if(scope!==state.demoScope||state.role!=='admin') return;
      if(typeof raw!=='string') throw new Error('پاسخ پشتیبان معتبر نیست.');
      backup=JSON.parse(raw);
      if(backup?.format!=='igedc-monthly-backup'||backup.period_year!==year||backup.period_month!==month||
        !Array.isArray(backup.activity_logs)||!Array.isArray(backup.monthly_submissions)){
        throw new Error('فایل با دورهٔ انتخابی هم‌خوانی ندارد.');
      }
      activityCount+=backup.activity_logs.length;
      submissionCount+=backup.monthly_submissions.length;
      rawMonths.push(raw);
    }
    const firstYear=Math.floor(start/12), firstMonth=start%12+1;
    const first=backupPeriodId(firstYear,firstMonth), last=backupPeriodId(p_year,p_month);
    const exportedAt=months===1?new Date(backup.exported_at).toISOString():new Date().toISOString();
    const timestamp=exportedAt.slice(0,19).replace(/[:T]/g,'-');
    let json=rawMonths[0];
    if(months>1){
      const metadata={format:'igedc-period-backup',version:1,calendar:'solar-hijri',exported_at:exportedAt,
        start_period:{year:firstYear,month:firstMonth},end_period:{year:p_year,month:p_month},month_count:months};
      // Preserve each database snapshot verbatim, including numeric precision.
      json=`${JSON.stringify(metadata,null,2).slice(0,-2)},\n  "periods": [\n${rawMonths.join(',\n')}\n  ]\n}`;
    }
    const file=format==='docx'?createMonthlyBackupWord(backup,FA_MONTHS[p_month-1],SRC_FA):
      new Blob([json,'\n'],{type:'application/json;charset=utf-8'});
    const url=URL.createObjectURL(file);
    const link=document.createElement('a');
    link.href=url;
    const periodId=months===1?last:`${first}_to_${last}`;
    link.download=`igedc-backup-${periodId}_${timestamp}Z.${format}`;
    link.hidden=true;
    document.body.append(link);
    try{link.click();}
    finally{
      link.remove();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
    }
    feedback.className='msg ok';
    const lastLabel=backupMonthLabel(p_year,p_month);
    const periodLabel=months===1?lastLabel:`${backupMonthLabel(firstYear,firstMonth)} تا ${lastLabel}`;
    feedback.textContent=`فایل ${periodLabel} آماده شد · ${faN(activityCount)} فعالیت، ${faN(submissionCount)} گزارش ماهانه`;
  }catch(e){
    if(scope===state.demoScope){feedback.className='msg err';feedback.textContent=e.message;}
  }finally{
    if(scope===state.demoScope) controls.forEach(control=>{control.disabled=false;});
  }
}

function syncLetterNumberField(){
  const noNumber=$('#eNoLetterNumber'), input=$('#eLetterNumber');
  input.disabled=noNumber.disabled||noNumber.checked;
  input.required=!noNumber.checked;
}
function letterNumberLabel(entry){
  return entry.no_letter_number?'فاقد شماره نامه':entry.letter_number||'—';
}
function clearEntry(){
  editing=null;
  $('#eDocumentType').value='';
  for(const s of ['#eHours','#eDocs','#eDay','#eMon','#eYearD','#eNotes','#eStake','#eLetterNumber']) $(s).value='';
  fillReportProjects('');
  $('#eNoLetterNumber').checked=false;
  syncLetterNumberField();
  fillReportSources(); refreshActivities();
}
function reportMsg(text,error=false){ const el=$('#eMsg'); el.className='msg '+(error?'err':'ok'); el.textContent=text; }
async function runReport(action, extra, success){
  if(reportBusy) return;
  reportBusy=true; renderMyRows(); reportMsg('');
  try{
    const period={...reportPeriod(),...extra};
    const result=await rpc('kpi_report_action',{p_action:action,...period});
    if(action==='submit'){
      const month=FA_MONTHS[period.p_month-1];
      success=result?.status==='submitted'?`خسته نباشید، گزارش ${month} ثبت نهایی شد.`:
        period.p_id!=null?'این فعالیت برای بررسی رئیس واحد ارسال شد.':`فعالیت‌های قابل ارسال گزارش ${month} برای رئیس واحد ارسال شدند.`;
    }
    if(action==='save'||action==='delete'){
      if(result?.status==='pending_review') success='تغییر ثبت شد؛ فعالیت‌های ارسال‌شده همچنان در صف بررسی هستند.';
      else if(result?.previous_status==='submitted') success='تغییر ثبت شد و گزارش به پیش‌نویس برگشت.';
      else if(result?.previous_status==='pending_review') success='آخرین فعالیت حذف شد و گزارش به پیش‌نویس برگشت.';
    }
    clearEntry();
    try{
      await loadAll();
      if(action==='submit'||action==='save'||action==='delete'||action==='reopen') {loadReportDeadline();updateDeadlineOverride();}
      await loadRowReviewFeedback();
      if(state.role==='admin') render();
      reportMsg(success);
    }catch(e){ reportMsg(success+' برای دریافت وضعیت جدید، صفحه را تازه کنید.',true); }
  }catch(e){
    reportMsg(e.message,true);
    if(state.role!=='admin') loadReportDeadline();
  }
  finally{ reportBusy=false; renderMyRows(); }
}
async function submitLog(){
  try{
    const source=$('#eSource').value;
    const aid=Number($('#eActivity').value), hours=Number($('#eHours').value||0), docs=Number($('#eDocs').value||0);
    if(!reportPeriod().p_employee) throw new Error('کارشناس را انتخاب کنید.');
    const projectId=Number($('#eProject').value);
    const stakeholder=$('#eStake').value;
    const missing=!Number.isInteger(projectId)||projectId<=0?['eProject','پروژه']:
      !stakeholder?['eStake','ذی‌نفع']:
      !source||(state.role!=='admin'&&editing===null&&HIDDEN_EXPERT_SOURCES.has(source))?['eSource','منبع ثبت']:
      !aid?['eActivity','نوع فعالیت']:null;
    if(missing){
      $('#'+missing[0]+'Picker').focus();
      throw new Error(missing[1]+' را انتخاب کنید.');
    }
    if(!Number.isFinite(hours)||hours<0||!Number.isInteger(docs)||docs<0||(hours===0&&docs===0)) throw new Error('نفرساعت یا تعداد معتبر وارد کنید.');
    const noLetterNumber=$('#eNoLetterNumber').checked;
    const letterNumber=noLetterNumber?null:$('#eLetterNumber').value.trim();
    if(!noLetterNumber&&!letterNumber){
      $('#eLetterNumber').focus();
      throw new Error('شماره نامه را وارد کنید یا گزینهٔ «فاقد شماره نامه» را تیک بزنید.');
    }
    const d=+$('#eDay').value, mo=+$('#eMon').value, yy=+$('#eYearD').value;
    if((d||mo||yy)&&(![d,mo,yy].every(Number.isInteger)||d<1||d>31||mo<1||mo>12||yy<1300||yy>1500)) throw new Error('تاریخ نامه را کامل و معتبر وارد کنید.');
    let date=null;
    if(d&&mo&&yy){
      date=j2g_exact(yy,mo,d);
      const [yd,md,dd]=persianParts(date);
      if(yd!==yy||md!==mo||dd!==d) throw new Error('تاریخ نامه معتبر نیست.');
    }
    const documentType=documentReviewMatrix.entryDocumentType();
    if(documentType&&docs<=0) throw new Error('برای مدرک مهندسی تعداد را بیشتر از صفر وارد کنید.');
    await reviewAndSave({activity_id:aid,source,document_type_code:documentType,
      stakeholder_id:Number(stakeholder)||null,project_id:projectId,
      hours,doc_count:docs,letter_number:letterNumber,no_letter_number:noLetterNumber,letter_date:date,notes:$('#eNotes').value||null});
  }catch(e){ reportMsg(e.message,true); }
}
const persianDay=new Intl.DateTimeFormat('en-US-u-ca-persian',{timeZone:'UTC',year:'numeric',month:'numeric',day:'numeric'});
function persianParts(iso){
  const parts=persianDay.formatToParts(new Date(iso+'T12:00:00Z'));
  return ['year','month','day'].map(key=>Number(parts.find(p=>p.type===key).value));
}
function editEntry(l){
  clearEntry(); editing=l.id;
  fillReportSources(l.source); refreshActivities();
  for(const [sel,list,id] of [['#eActivity',state.activities,l.activity_id],['#eStake',state.stakeholders,l.stakeholder_id??'none'],['#eProject',state.projects,l.project_id]]){
    if(id!=null && ![...$(sel).options].some(o=>String(o.value)===String(id))){
      const item=list.find(i=>i.id===id);
      const label=sel==='#eActivity'?expertTechnicalInquiryLabel(item):null;
      $(sel).add(new Option(label||item?.name_fa||item?.specific_title||item?.general_fa||'گزینهٔ قبلی',id));
    }
    $(sel).value=id??'';
  }
  $('#eDocumentType').value=l.document_type_code||'';
  $('#eHours').value=l.hours; $('#eDocs').value=l.doc_count; $('#eNotes').value=l.notes||'';
  $('#eLetterNumber').value=l.letter_number||'';
  $('#eNoLetterNumber').checked=l.no_letter_number===true;
  if(l.letter_date){ const [y,m,d]=persianParts(l.letter_date); $('#eDay').value=d; $('#eMon').value=m; $('#eYearD').value=y; }
  updateHint(); renderMyRows(); $('#eHours').focus();
}
let rowReviewFeedback={}, rowReviewPeriod='', rowReviewRequest=0, rowReviewReady=false;
async function loadRowReviewFeedback(){
  if(state.tab!=='form') return;
  const period=reportPeriod(), key=JSON.stringify(period), scope=state.demoScope, request=++rowReviewRequest;
  if(key!==rowReviewPeriod){rowReviewFeedback={};rowReviewPeriod=key;rowReviewReady=false;}
  if(!period.p_employee) return;
  try{
    const result=await rpc('kpi_activity_review_feedback',period);
    if(request===rowReviewRequest&&scope===state.demoScope&&state.tab==='form'&&key===JSON.stringify(reportPeriod())){
      rowReviewFeedback=result||{};
      rowReviewReady=true;
      if(editing!=null&&rowReviewFeedback[editing]?.decision==='approved'){
        clearEntry();reportMsg('فعالیت در حال ویرایش تأیید و قفل شد.',true);
      }
      renderMyRows();
    }
  }catch(e){
    if(request===rowReviewRequest&&scope===state.demoScope&&state.tab==='form'){rowReviewReady=false;renderMyRows();reportMsg(e.message,true);}
  }
}

function renderMyRows(){
  if(!state.tabs.includes('form')) return;
  const {p_employee:eid,p_year:y,p_month:m}=reportPeriod();
  const submission=state.submissions.find(s=>s.employee_id===eid&&s.period_year===y&&s.period_month===m);
  const status=submission?.status;
  const rejection=$('#reportRejection');
  rejection.hidden=!submission?.rejection_reason;
  rejection.textContent=submission?.rejection_reason||'';
  const pending=status==='pending_review';
  const finalized=status==='submitted';
  const deadline=reportDeadlineState(),locked=deadline.locked;
  lastReportEditLock=locked;
  const rows=state.logs.filter(l=>l.employee?.id===eid&&l.period_year===y&&l.period_month===m);
  const feedbackReady=rowReviewReady&&rowReviewPeriod===JSON.stringify(reportPeriod());
  const feedback=feedbackReady?rowReviewFeedback:{};
  const decisionFor=l=>finalized?{decision:'approved'}:feedback[l.id];
  const isApproved=l=>decisionFor(l)?.decision==='approved';
  const isSendable=l=>{const d=decisionFor(l);return !d||d.decision==='rejected'&&d.revised;};
  const hasLocked=rows.some(isApproved);
  if(editing!=null&&(finalized||feedbackReady&&feedback[editing]?.decision==='approved')) clearEntry();
  const editable=Boolean(eid)&&!locked&&!reportBusy;
  const rowEditable=editable&&feedbackReady&&editing===null;
  const sendAllowed=rowEditable;
  const numPending=rows.filter(l=>decisionFor(l)?.decision==='pending').length;
  const numApproved=rows.filter(isApproved).length;
  const numDraft=rows.filter(isSendable).length;
  const reportLabel=finalized?'گزارش ثبت نهایی شده است. فعالیت‌های تأییدشده قفل‌اند.':
    pending?'فعالیت‌های ارسال‌شده در انتظار بررسی رئیس واحد هستند.':status==='draft'?'گزارش در وضعیت پیش‌نویس است.':'هنوز گزارشی برای این ماه ارسال نشده است.';
  $('#reportState').textContent=!eid?'ابتدا کارشناس را انتخاب کنید.':reportLabel+
    (feedbackReady&&rows.length?` تأییدشده: ${faN(numApproved)} · در انتظار: ${faN(numPending)} · آماده ارسال: ${faN(numDraft)}`:'')+
    (locked?' مهلت ثبت و ویرایش به پایان رسیده است.':'');
  for(const sel of formFields) $(sel).disabled=!editable;
  syncLetterNumberField();
  $('#eYear').disabled=$('#eMonth').disabled=reportBusy;
  $('#ePerson').disabled=state.role!=='admin'||reportBusy;
  $('#eSubmit').disabled=!editable;
  const allApproved=rows.length>0&&numApproved===rows.length;
  $('#eSubmitMonth').textContent=state.role==='head'||allApproved?'ثبت نهایی گزارش':state.role==='admin'?'ثبت یا ارسال یکجای گزارش':'ارسال یکجای فعالیت‌ها';
  syncReportPickers(editable);
  $('#eSubmit').textContent=editing?'ذخیرهٔ ویرایش':'ذخیرهٔ فعالیت';
  $('#eCancelEdit').hidden=!editing||locked;
  $('#eCancelEdit').disabled=reportBusy;
  reportSubmitReady=editable&&feedbackReady&&!finalized&&rows.length>0&&editing===null&&(numDraft>0||allApproved);
  renderReportDeadline();
  $('#eReopen').hidden=state.role!=='admin'||(!pending&&!finalized&&!hasLocked);
  $('#eReopen').disabled=reportBusy;
  if(!rows.length){ $('#myRows').innerHTML=emptyBox(eid?'فعالیتی برای این دوره ثبت نشده است.':'کارشناس را انتخاب کنید.'); return; }
  let h='<table><tr><th>منبع</th><th>فعالیت</th><th>پروژه</th><th>ذی‌نفع</th><th>نفرساعت</th><th>تعداد</th><th>شماره نامه</th><th>تاریخ نامه (میلادی)</th><th>نتیجهٔ بررسی</th><th>عملیات</th></tr>';
  rows.forEach((l,i)=>{
    const decision=decisionFor(l);
    const result=isApproved(l)?'تأیید شد · قفل':decision?.decision==='pending'?'در انتظار بررسی':decision?.decision==='rejected'?
      `<span class="msg err">${decision.revised?'اصلاح شد':'نیازمند اصلاح'} · ${esc(decision.reason)}</span>`:feedbackReady?'پیش‌نویس':'در حال دریافت وضعیت';
    const project=state.projects.find(p=>p.id===l.project_id);
    const actions=isApproved(l)?'<span>قفل شده</span>':rowEditable?
      `<button class="ghost" data-edit="${i}">ویرایش</button><button class="del" data-delete="${i}">حذف</button>${state.role!=='head'&&sendAllowed&&isSendable(l)?`<button class="primary" data-send="${i}"${state.role!=='admin'&&(!deadline.matching||deadline.matching.error)?' disabled':''}>ارسال تکی</button>`:''}`:'';
    h+=`<tr><td>${esc(SRC_FA[l.source]||l.source)}</td><td>${esc(l.activity?.specific_title||l.activity?.general_fa||'—')}${documentReviewMatrix.entrySummary(l)}</td><td>${esc(project?.name_fa||'—')}</td><td>${esc(l.stakeholder?.name_fa||'—')}</td><td>${fmt(l.hours)}</td><td>${fmt(l.doc_count)}</td><td dir="auto">${esc(letterNumberLabel(l))}</td><td class="ltr">${esc(l.letter_date||'—')}</td><td>${result}</td><td>${actions}</td></tr>`;
  });
  const t=tally(rows);
  h+=`</table><div class="row-total">جمع این ماه: <b>${faN(t.hours)}</b> نفرساعت · ${actLabel(t.count)} · ${faN(rows.length)} ردیف ثبت‌شده</div>`;
  $('#myRows').innerHTML=h;
  $('#myRows').querySelectorAll('[data-edit]').forEach(b=>b.onclick=()=>editEntry(rows[b.dataset.edit]));
  $('#myRows').querySelectorAll('[data-delete]').forEach(b=>b.onclick=()=>{
    if(confirm('این فعالیت حذف شود؟')) runReport('delete',{p_id:rows[b.dataset.delete].id},'فعالیت حذف شد.');
  });
  $('#myRows').querySelectorAll('[data-send]').forEach(b=>b.onclick=()=>{
    if(confirm('فقط همین فعالیت برای رئیس واحد ارسال شود؟')) runReport('submit',{p_id:rows[b.dataset.send].id});
  });
}

/* ================= بررسی رئیس واحد ================= */
let headRequest=0;
let reviewDecisionBusy=false;
function openHeadReview(){
  if(!$('#reviewYear').options.length){
    const today=new Intl.DateTimeFormat('en-US-u-ca-persian',{
      year:'numeric',month:'numeric',timeZone:'Asia/Tehran'
    }).formatToParts(new Date());
    const year=Number(today.find(x=>x.type==='year').value);
    const month=Number(today.find(x=>x.type==='month').value);
    const years=Array.from({length:year-1299},(_,i)=>year+1-i);
    fillSelect('#reviewYear',years.map(v=>({v,t:String(v)})),year);
    fillSelect('#reviewMonth',FA_MONTHS.map((t,i)=>({v:i+1,t})),month);
  }
  loadHeadReports();
}
function headReviewMessage(message,error=false){
  const el=$('#reviewMsg');
  el.className='msg '+(error?'err':'ok');
  el.textContent=message;
}
async function loadHeadReports(message=''){
  if(!['head','admin'].includes(state.role)||state.tab!=='review') return;
  const role=state.role;
  const request=++headRequest;
  const current=()=>request===headRequest&&state.role===role&&state.tab==='review';
  const period={p_year:Number($('#reviewYear').value),p_month:Number($('#reviewMonth').value)};
  const container=$('#reviewReports');
  const openReports=new Set([...container.querySelectorAll('details[open]')].map(node=>node.dataset.reviewEmployee));
  headReviewMessage('در حال دریافت گزارش‌ها…');
  try{
    const reports=await rpc('kpi_head_report_queue',period);
    if(!current()) return;
    container.replaceChildren();
    headReviewMessage(message||(!reports.length?'گزارشی در انتظار بررسی این دوره نیست.':''));
    for(const report of reports){
      const block=document.createElement('details');
      block.className='card';
      block.dataset.reviewEmployee=report.employee_id;
      block.open=openReports.has(String(report.employee_id))||reports.length===1;
      const summary=document.createElement('summary');
      const outstanding=report.activities.filter(row=>!row.decision).length;
      summary.textContent=report.name+' ('+report.employee_no+')'+(role==='admin'?' · '+report.department:'')+
        ' · '+faN(outstanding)+' ردیف در انتظار بررسی';
      const values=report.activities.map(row=>[
        SRC_FA[row.source]||row.source,row.activity,row.project,row.stakeholder,
        Number(row.hours),Number(row.count),letterNumberLabel(row),row.letter_date,row.notes,row.quality_reason,
        row.decision==='approved'?'تأیید شد':row.decision==='rejected'?'رد شد':'در انتظار بررسی'
      ]);
      const rows=report.activities.map((row,index)=>{
        const cells=values[index].slice(0,-1).map(value=>esc(typeof value==='number'?fmt(value):value||'—'));
        if(row.decision==='approved') return [...cells,'تأیید شد'];
        if(row.decision==='rejected') return [...cells,`<span class="msg err">رد شد · ${esc(row.review_reason)}</span>`];
        return [...cells,`<div class="drow"><button type="button" class="ghost" data-review-row="${index}" data-decision="approved">تأیید ردیف</button><button type="button" class="ghost" data-review-row="${index}" data-decision="rejected">رد ردیف</button></div>`];
      });
      const table=document.createElement('div');
      table.className='tblwrap';
      table.innerHTML=managementTable(['منبع','فعالیت','پروژه','ذینفع','نفرساعت','تعداد','شماره نامه','تاریخ نامه (میلادی)',
        'توضیحات','دلیل کنترل کیفیت','بررسی ردیف'],rows,'فعالیتی ثبت نشده است.');
      const actions=document.createElement('div');
      actions.className='actions';
      actions.innerHTML='<button type="button" class="primary" data-review-all data-decision="approved">تأیید همه</button>'+
        '<button type="button" class="ghost" data-review-all data-decision="rejected">رد همه</button>';
      block.append(summary,actions,table);
      if(role==='head'&&values.length){
        enableScopedTableControls(block,table.querySelector('table'),'فعالیت‌های '+report.name,values);
      }
      const controls=block.querySelectorAll('[data-review-row], [data-review-all]');
      controls.forEach(button=>{
        button.onclick=async()=>{
          if(!current()||reviewDecisionBusy) return;
          const all=button.hasAttribute('data-review-all'), decision=button.dataset.decision;
          const row=all?null:report.activities[Number(button.dataset.reviewRow)];
          const allRows=`همهٔ ${faN(report.activities.length)} ردیف ارسال‌شدهٔ ${report.name}`;
          const target=all?allRows:row.activity+' · '+report.name;
          reviewDecisionBusy=true;
          controls.forEach(control=>control.disabled=true);
          try{
            const reason=decision==='rejected'?await askRejectionReason(target,all?'رد همهٔ ردیف‌ها':'رد ردیف فعالیت'):null;
            if(!current()||(decision==='rejected'&&reason===null)) return;
            if(decision==='approved'&&!confirm(all?`${allRows} تأیید شوند؟`:'این ردیف تأیید شود؟')) return;
            const result=await rpc('kpi_decide_activity_review',{...period,p_employee:report.employee_id,
              p_requested_at:report.requested_at,p_id:row?.id??null,p_decision:decision,p_reason:reason});
            if(!current()) return;
            const feedback=result.status==='submitted'?'همهٔ ردیف‌ها تأیید شدند و گزارش نهایی شد.':
              result.status==='draft'?(Number(result.rejected)>0?'ردیف‌های ردشده برای اصلاح به ثبت‌کننده برگشتند.':'تصمیم ثبت شد؛ فعالیت‌های ارسال‌نشده همچنان پیش‌نویس‌اند.'):'تصمیم این ردیف ثبت شد.';
            if(row) button.closest('td').textContent=decision==='approved'?'تأیید شد':'رد شد · '+reason;
            await loadHeadReports(feedback);
          }catch(e){
            if(current()) headReviewMessage(e.message,true);
          }finally{
            reviewDecisionBusy=false;
            controls.forEach(control=>control.disabled=false);
          }
        };
      });
      container.append(block);
    }
  }catch(e){
    if(current()) headReviewMessage(e.message,true);
  }
}

/* ================= گزارش‌های فقط‌خواندنی مدیریت ================= */
let leadershipRequest=0;
async function openLeadershipReport(){
  const scope=state.demoScope;
  const design=state.role==='management'&&state.permissions.includes('organization');
  $('#tab-leadership').classList.toggle('engineering-design',design);
  $('#tab-leadership > .card').classList.toggle('leadership-header',design);
  $('#leadershipTitle').textContent=ROLE_LABEL[state.role];
  $('#leadershipContent').replaceChildren();
  $('#approveMonthlySummary').hidden=true;
  const date=new Intl.DateTimeFormat('en-US-u-ca-persian',{timeZone:'Asia/Tehran',year:'numeric',month:'numeric'})
    .formatToParts(new Date());
  const year=Number(date.find(p=>p.type==='year').value), month=Number(date.find(p=>p.type==='month').value);
  const fallback=year*100+month;
  fillSelect('#leadershipUnit',[{v:'',t:'همه واحدها'}],'');
  fillSelect('#leadershipPerson',[{v:'',t:'همه نفرات'}],'');
  $('#leadershipUnitLabel').hidden=!state.permissions.includes('units');
  $('#leadershipPersonLabel').hidden=!state.permissions.includes('people');
  try{
    const periods=await rpc('kpi_scoped_report');
    if(scope!==state.demoScope||state.tab!=='leadership') return;
    const options=[...new Set([fallback,...periods.map(p=>p.year*100+p.month)])].sort((a,b)=>b-a);
    fillSelect('#leadershipPeriod',options.map(v=>({v,t:FA_MONTHS[v%100-1]+' '+faN(Math.floor(v/100))})),options[0]);
    await loadLeadershipReport();
  }catch(e){if(scope===state.demoScope&&state.tab==='leadership') $('#leadershipMsg').textContent=e.message;}
}
async function loadLeadershipReport(){
  const request=++leadershipRequest, scope=state.demoScope, value=Number($('#leadershipPeriod').value);
  const unit=$('#leadershipUnit'), person=$('#leadershipPerson'), content=$('#leadershipContent');
  const departmentId=Number(unit.value)||null, personId=Number(person.value)||null;
  const approveButton=$('#approveMonthlySummary');
  approveButton.hidden=true;
  approveButton.onclick=null;
  content.replaceChildren();
  if(!value) return;
  $('#leadershipMsg').textContent='در حال دریافت گزارش…';
  const current=()=>request===leadershipRequest&&scope===state.demoScope&&state.tab==='leadership';
  try{
    const data=await rpc('kpi_scoped_report',{
      p_year:Math.floor(value/100),p_month:value%100,p_department:departmentId,p_employee:personId
    });
    if(!current()) return;
    const message=$('#leadershipMsg');
    message.textContent='';
    if(data.awaiting_monthly_approval){
      message.textContent='گزارش این ماه پس از تأیید معاون مدیر در امور مهندسی نمایش داده می‌شود.';
      return;
    }
    if(data.monthly_approval){
      const {approved,revision}=data.monthly_approval;
      message.textContent=approved?'گزارش این ماه تأیید شده و برای مدیر و مدیرعامل قابل مشاهده است.':
        revision?'گزارش این ماه در انتظار تأیید معاون است.':'هنوز گزارش تأییدشده‌ای برای این ماه وجود ندارد.';
      approveButton.hidden=approved||!revision;
      approveButton.disabled=false;
      approveButton.onclick=async ()=>{
        if(!current()||approveButton.disabled) return;
        if(!window.confirm('گزارش این ماه برای مدیر و مدیرعامل منتشر شود؟')) return;
        approveButton.disabled=true;
        try{
          await rpc('kpi_approve_monthly_summary',{p_year:Math.floor(value/100),p_month:value%100,p_revision:revision});
          if(current()) await loadLeadershipReport();
        }catch(e){
          if(current()){
            message.textContent=e.message;
            approveButton.disabled=false;
          }
        }
      };
    }
    if(data.units&&!departmentId) fillSelect('#leadershipUnit',[{v:'',t:'همه واحدها'},...data.units.map(u=>({v:u.id,t:u.name}))],'');
    if(data.people&&!personId) fillSelect('#leadershipPerson',[{v:'',t:'همه نفرات'},...data.people.map(p=>({v:p.id,t:p.name}))],'');

    const showDesign=state.role==='management'&&Boolean(data.management_summary&&data.organization);
    if(showDesign) renderLeadershipSummary(content,data,value);
    else if(data.organization){
      const summary=document.createElement('section');
      summary.className='management-kpis';
      const metrics=[['نفرساعت',data.organization.hours],['تعداد فعالیت',data.organization.activities],
        ['مدرک / موضوع',data.organization.documents],['گزارش‌های نهایی',data.organization.reports],
        ['مجموع ارزش',data.organization.value],['مجموع تلاش',data.organization.effort],
        ['نسبت ارزش به تلاش',data.organization.effort>0?data.organization.value/data.organization.effort:null]];
      summary.innerHTML=metrics.map(([label,value])=>`<article class="card"><h3>${label}</h3><strong>${value===null?'—':faN(value)}</strong></article>`).join('');
      content.append(summary);
    }

    documentReviewMatrix.addLeadershipTotals(content,data.organization);
    if(['engineering_viewer','management','executive_viewer'].includes(state.role)){
      const charts=document.createElement('section');
      charts.className='grid';
      charts.setAttribute('aria-label','نمودارهای گزارش');
      content.append(charts);
      loadLeadershipCharts(charts,data,value,departmentId,personId,current);
    }
    const columns=['نفرساعت','تعداد فعالیت','مدرک / موضوع'];
    const measures=row=>[Number(row.hours),Number(row.activities),Number(row.documents)];
    if(data.units){
      const unitsTarget=showDesign?$('#leadershipFigures'):content;
      addScopedTable(unitsTarget,'عملکرد واحدها',['واحد','گزارش‌های نهایی',...columns],
        data.units.map(u=>[u.name,Number(u.reports),...measures(u)]),'units');
    }
    if(data.people){
      const unitsVisible=state.permissions.includes('units');
      addScopedTable(content,state.role==='head'?'نفرات زیرمجموعه':'عملکرد نفرات',
        ['نام',...(unitsVisible?['واحد']:[]),'وضعیت',...columns],
        data.people.map(p=>[p.name,...(unitsVisible?[p.unit]:[]),p.submitted?'نهایی':'فاقد گزارش نهایی',...measures(p)]));
    }
    for(const [key,title] of [['projects','پروژه‌ها'],['stakeholders','ذینفعان'],['activities','فعالیت‌ها'],['sources','منابع ثبت']]){
      if(state.permissions.includes(key)) addScopedTable(content,title,['عنوان',...columns,'ارزش','تلاش'],
        (data[key]||[]).map(row=>[(key==='sources'?SRC_FA[row.name]:null)||row.name||'ثبت نشده',...measures(row),Number(row.value),Number(row.effort)]),key);
    }
    if(data.details){
      const optional=[['activities','فعالیت','activity'],['projects','پروژه','project'],['stakeholders','ذینفع','stakeholder']]
        .filter(([key])=>state.permissions.includes(key));
      addScopedTable(content,'جزئیات فعالیت‌های نهایی',[
        ...optional.map(([,label])=>label),...(state.permissions.includes('sources')?['منبع']:[]),'نفرساعت','مدرک / موضوع','شماره نامه','تاریخ نامه','توضیحات'
      ],data.details.map(row=>[...optional.map(([, ,key])=>row[key]),...(state.permissions.includes('sources')?[SRC_FA[row.source]||row.source]:[]),Number(row.hours),
        Number(row.documents),letterNumberLabel(row),row.letter_date,row.notes]));
    }
  }catch(e){if(current()) $('#leadershipMsg').textContent=e.message;}
}
async function loadLeadershipCharts(container,data,period,departmentId,personId,current){
  const byHours=rows=>rows.sort((a,b)=>b.v-a.v);
  const addChart=(title,rows,options={},types=['bar','pie'],wide=false)=>{
    const card=document.createElement('section');
    card.className=wide?'card c3':'card';
    const heading=document.createElement('div');
    heading.className='chart-heading';
    const name=document.createElement('h3');
    name.textContent=title;
    const label=document.createElement('label');
    label.className='chart-view-control';
    const choice=document.createElement('select');
    choice.setAttribute('aria-label','نوع نمودار '+title);
    const names={bar:'میله‌ای',pie:'دایره‌ای',bubble:'حبابی'};
    choice.replaceChildren(...types.map(type=>new Option(names[type],type)));
    label.append('نوع نمودار ',choice);
    heading.append(name,label);
    const chart=document.createElement('div');
    chart.className='chart';
    choice.onchange=()=>{chart.innerHTML=selectableChartMarkup(choice.value,rows,options);};
    choice.onchange();
    card.append(heading,chart);
    container.append(card);
  };

  try{
    const charts=state.permissions.some(p=>['organization','units','activities'].includes(p))
      ? await rpc('kpi_leadership_charts',{
        p_year:Math.floor(period/100),p_month:period%100,p_department:departmentId,p_employee:personId
      }) : {};
    if(!current()||charts.awaiting_monthly_approval) return;
    if(charts.monthly){
      const trend=charts.monthly.map(row=>({
        t:FA_MONTHS[row.month-1],t2:row.year,v:row.hours,n:row.activities,
        c:row.year*100+row.month===period?'#1d5bd8':'#9db8ec'
      }));
      addChart('روند ماهانه نفرساعت و تعداد فعالیت',trend,{vertical:true},['bar','pie'],true);
      const fallback=$('#leadershipTrendFallback');
      if(fallback) fallback.hidden=true;

      const scoreTrend=charts.monthly.map(row=>({
        key:row.year*100+row.month,value:row.value,effort:row.effort,
        ratio:row.effort>0?row.value/row.effort:null
      }));
      const scoreCard=document.createElement('section');
      scoreCard.className='card c3 ve-monthly';
      scoreCard.innerHTML='<h3>روند ماهانهٔ ارزش و تلاش</h3>'+valueEffortChart(scoreTrend,period,false);
      container.append(scoreCard);
    }
    if(charts.coverage){
      const {eligible,submitted}=charts.coverage;
      addChart('وضعیت گزارش‌دهی ماه',[
        {t:'گزارش داده‌اند',v:submitted},{t:'گزارش نداده‌اند',v:eligible-submitted}
      ],{unit:' نفر',colors:['#10b981','#f43f5e'],pieOptions:{
        center:Math.round(percent(submitted,eligible)),centerSuffix:'%',centerLabel:'درصد گزارش‌دهی'
      }},['pie','bar']);
    }
    if(data.units&&charts.capacity){
      const capacityCard=document.createElement('section');
      capacityCard.className='card c3 capacity-card';
      capacityCard.innerHTML='<h3>بار دپارتمان‌ها در مقابل ظرفیت</h3>'+departmentCapacityChart(byHours(data.units.map(row=>({
        t:row.name,v:Number(row.hours),n:Number(row.activities),capacity:(charts.capacity[row.id]??0)*180
      }))),{period:`${FA_MONTHS[period%100-1]} ${Math.floor(period/100)}`,hoursLabel:'نفرساعت نهایی'});
      container.append(capacityCard);
    }
    if(charts.points){
      const points=charts.points.map(row=>({t:row.title,x:row.value,y:row.effort,h:Number(row.hours),n:Number(row.activities)}));
      const priorities=document.createElement('section');
      priorities.className='card c3';
      const grid=document.createElement('div');
      grid.className='priority-grid';
      priorities.innerHTML='<h3>اولویت‌بندی ارزش و تلاش</h3>';
      priorities.append(grid);
      const groups=renderPriorities(points,Number(data.organization?.hours??points.reduce((total,row)=>total+row.h,0)),grid);
      addChart('توزیع نفرساعت بر اساس ارزش و تلاش',groups.filter(row=>row.count).map(row=>({
        t:row.t,v:row.hours,n:row.events
      })),{bubbleRows:points},['bar','pie','bubble'],true);
      container.append(priorities);
    }
    for(const [key,title] of [
      ['activities','نفرساعت و تعداد فعالیت به تفکیک فعالیت'],
      ['stakeholders','مقایسهٔ ذی‌نفعان'],
      ['projects','مقایسهٔ پروژه‌ها'],
      ['sources','سهم منابع ثبت']
    ]){
      if(!state.permissions.includes(key)) continue;
      const rows=byHours((data[key]||[]).map(row=>({
        t:(key==='sources'?SRC_FA[row.name]:null)||row.name||'ثبت نشده',v:row.hours,n:row.activities
      })));
      addChart(title,key==='sources'?rows:rows.slice(0,12),{},key==='sources'?['pie','bar']:['bar','pie'],key!=='sources');
    }
  }catch(e){
    if(current()){
      const note=document.createElement('p');
      note.className='msg err';
      note.textContent='دریافت نمودارها انجام نشد. '+e.message;
      container.append(note);
    }
  }
}

function renderLeadershipSummary(content,data,period){
  const official=data.organization, summary=data.management_summary;
  const month=FA_MONTHS[period%100-1], year=Math.floor(period/100);
  const reports=Number(official.reports), eligible=Number(summary.eligible);
  const metrics=[
    ['نفرساعت نهایی',official.hours,'ساعت گزارش‌شده'],
    ['تعداد فعالیت‌ها',official.activities,faN(official.documents)+' مدرک / موضوع'],
    ['پوشش گزارش‌دهی',eligible?faN(Math.round(reports/eligible*100))+'٪':null,
      faN(reports)+' از '+faN(eligible)+' گزارش نهایی'],
    ['نسبت ارزش به تلاش',official.effort>0?official.value/official.effort:null,
      'ارزش '+faN(official.value)+' / تلاش '+faN(official.effort)]
  ];
  const mainCards=metrics.map(([label,value,note])=>
    `<article class="card"><h3>${label}</h3><strong>${value===null?'—':esc(typeof value==='number'?faN(value):value)}</strong><p class="hint">${esc(note)}</p></article>`).join('');
  const trend=summary.trend.map(row=>({
    t:FA_MONTHS[row.month-1],t2:row.year===year?'':faN(row.year),
    v:row.hours,c:row.year*100+row.month===period?'#0d8d83':'#a3cad4'
  }));
  const links=[['units','عملکرد واحدها'],['projects','پروژه‌ها'],['stakeholders','ذینفعان'],['activities','فعالیت‌ها'],['sources','منابع ثبت']]
    .filter(([key])=>key==='units'?Boolean(data.units):state.permissions.includes(key))
    .map(([key,label])=>`<a href="#leadership-section-${key}">${label}</a>`).join('');
  content.innerHTML=`<section class="leadership-banner"><h2>عملکرد ${month} ${faN(year)}</h2><p>گزارش‌های نهایی معاونت مهندسی</p></section>
    <section class="leadership-kpis" aria-label="شاخص‌های عملکرد">${mainCards}</section>

    ${links?`<nav class="leadership-sections" aria-label="بخش‌های گزارش">${links}</nav>`:''}
    <div class="leadership-figures" id="leadershipFigures"><section class="card" id="leadershipTrendFallback"><h3>روند نفرساعت نهایی</h3>
    ${trend.some(row=>row.v!=null)?vbar(trend):emptyBox('در این بازه گزارش نهایی ثبت نشده است.')}</section></div>`;
}
function addScopedTable(content,title,columns,rows,sectionKey=null){
  const section=document.createElement('section');
  if(sectionKey) section.id='leadership-section-'+sectionKey;
  section.className='card';
  const heading=document.createElement('h3');
  heading.textContent=title;
  const table=document.createElement('div');
  table.className='tblwrap';
  const displayRows=rows.map(row=>row.map(value=>typeof value==='number'?faN(value):value??'—'));
  table.innerHTML=managementTable(columns,displayRows.map(row=>row.map(esc)),'داده‌ای برای نمایش وجود ندارد.');
  section.append(heading,table);
  if(rows.length&&['head','engineering_viewer','management','executive_viewer'].includes(state.role)){
    enableScopedTableControls(section,table.querySelector('table'),title,rows);
  }
  content.append(section);
}

function enableScopedTableControls(section,table,title,rows){
  const searchKey=value=>personSearchKey(value).replace(/٬/g,'').replace(/٫/g,'.');
  const collator=new Intl.Collator('fa',{numeric:true,sensitivity:'base'});
  const tbody=table.tBodies[0];
  const entries=Array.from(tbody.rows,(element,index)=>({
    element,values:rows[index],
    key:searchKey([...Array.from(element.cells,cell=>cell.textContent),...rows[index]].join(' '))
  }));

  const toolbar=document.createElement('div');
  toolbar.className='scoped-table-tools';
  const search=document.createElement('input');
  search.type='search';
  search.placeholder='جست‌وجو در جدول…';
  search.setAttribute('aria-label','جست‌وجو در جدول '+title);
  const status=document.createElement('span');
  status.className='hint';
  status.setAttribute('role','status');
  toolbar.append(search,status);
  section.insertBefore(toolbar,table.parentElement);

  search.oninput=()=>{
    const terms=searchKey(search.value).split(/\s+/).filter(Boolean);
    let visible=0;
    for(const entry of entries){
      entry.element.hidden=!terms.every(term=>entry.key.includes(term));
      if(!entry.element.hidden) visible++;
    }
    status.textContent=visible?`${faN(visible)} از ${faN(entries.length)} ردیف`:'نتیجه‌ای پیدا نشد.';
  };

  const headers=Array.from(table.tHead.rows[0].cells);
  headers.forEach((header,index)=>{
    const numeric=rows.some(row=>typeof row[index]==='number');
    const button=document.createElement('button');
    button.type='button';
    button.className='scoped-sort-button';
    button.textContent=header.textContent;
    header.replaceChildren(button);
    button.onclick=()=>{
      const previous=header.getAttribute('aria-sort');
      const ascending=previous?previous==='descending':!numeric;
      headers.forEach(cell=>cell.removeAttribute('aria-sort'));
      header.setAttribute('aria-sort',ascending?'ascending':'descending');
      const direction=ascending?1:-1;
      const sorted=[...entries].sort((a,b)=>{
        const left=a.values[index], right=b.values[index];
        if(numeric) return direction*(left-right);
        return direction*collator.compare(searchKey(left),searchKey(right));
      });
      tbody.append(...sorted.map(entry=>entry.element));
    };
  });
}

const LEVEL_ROLES=['expert','head','engineering_viewer','management','executive_viewer'];
const PERMISSION_LABELS={
  own_entry:'ثبت و ویرایش گزارش خود',review:'تأیید یا رد گزارش زیرمجموعه',organization:'خلاصه عملکرد',
  units:'عملکرد واحدها',people:'مشاهده نفرات و جزئیات فردی',stakeholders:'گزارش ذینفعان',
  activities:'گزارش فعالیت‌ها',projects:'گزارش پروژه‌ها',sources:'گزارش منابع ثبت'
};
let levelSettings=null,levelRequest=0;
function drawLevelPermissions(){
  const role=$('#levelRole').value, values=levelSettings?.[role], fields=$('#levelFields');
  fields.replaceChildren();
  fields.disabled=!values;
  $('#levelSave').disabled=!values;
  if(!values) return;
  for(const [key,name] of Object.entries(PERMISSION_LABELS)){
    if(key==='review'&&role!=='head') continue;
    const label=document.createElement('label');
    const box=document.createElement('input');
    box.type='checkbox';
    box.value=key;
    box.checked=values.permissions.includes(key);
    label.append(box,document.createTextNode(name));
    fields.append(label);
  }
}
async function loadLevelPermissions(){
  const scope=state.demoScope, request=++levelRequest;
  const current=()=>scope===state.demoScope&&request===levelRequest&&state.tab==='access';
  levelSettings=null;
  drawLevelPermissions();
  $('#levelMsg').className='msg';
  $('#levelMsg').textContent='در حال دریافت مجوزها…';
  try{
    const values=await rpc('kpi_role_permissions');
    if(!current()) return;
    levelSettings=values;
    drawLevelPermissions();
    $('#levelMsg').textContent='';
  }catch(e){if(current()) $('#levelMsg').textContent=e.message;}
}
async function saveLevelPermissions(event){
  event.preventDefault();
  const role=$('#levelRole').value, values=levelSettings?.[role], scope=state.demoScope;
  if(state.role!=='admin'||!values||$('#levelSave').disabled) return;
  const request=++levelRequest;
  const current=()=>request===levelRequest&&scope===state.demoScope&&state.tab==='access';
  const permissions=[...$('#levelFields').querySelectorAll('input:checked')].map(input=>input.value);
  $('#levelFields').disabled=$('#levelRole').disabled=$('#levelSave').disabled=true;
  const msg=$('#levelMsg');
  msg.textContent='در حال ذخیره…';
  try{
    const saved=await rpc('kpi_save_role_permissions',{p_role:role,p_permissions:permissions,p_version:values.version});
    if(!current()) return;
    levelSettings[role]=saved;
    drawLevelPermissions();
    msg.className='msg ok';
    msg.textContent='دسترسی‌های این سطح ذخیره شد.';
  }catch(e){
    if(current()){msg.className='msg err';msg.textContent=e.message;}
  }finally{
    if(current()) $('#levelFields').disabled=$('#levelRole').disabled=$('#levelSave').disabled=false;
  }
}

/* ================= حساب‌ها و نقش‌ها (ادمین) ================= */
function accMsg(text,error=false){ const el=$('#accMsg'); el.className='msg '+(error?'err':'ok'); el.textContent=text; }
function roleMsgText(text,error=false){ const el=$('#roleMsg'); el.className='msg '+(error?'err':'ok'); el.textContent=text; }
function randomPassword(len=12){
  const abc='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';
  const buf=new Uint32Array(len); (crypto.getRandomValues?crypto.getRandomValues(buf):buf.fill(0));
  let out=''; for(const x of buf){ out+=abc[x%abc.length]; }
  return out;
}
let accountPasswordBusy=false;
function accountPasswordButton(account,index,initial=false){
  if(!account.can_reset_password) return '—';
  return `<button type="button" class="ghost" data-account-password="${index}">${initial?'صدور رمز اولیه':'بازنشانی رمز'}</button>`;
}
async function loadAccounts(){
  if(state.role!=='admin') return;
  const scope=state.demoScope;
  const current=()=>scope===state.demoScope&&state.role==='admin'&&state.tab==='accounts';
  $('#accountsTable').innerHTML=emptyBox('در حال دریافت حساب‌ها…');
  $('#leadershipAccounts').replaceChildren();
  $('#lastAccountSignIn').textContent='';
  $('#accountPasswordMsg').textContent='';
  try{
    const rows=await rpc('kpi_accounts');
    if(!current()) return;
    renderAccounts(rows||[]);
    for(const button of document.querySelectorAll('[data-account-password]')){
      button.onclick=()=>issueAccountPassword(rows[Number(button.dataset.accountPassword)],button,current);
    }
  }catch(e){
    if(current()) $('#accountsTable').innerHTML=emptyBox('دریافت فهرست حساب‌ها ناموفق بود: '+e.message);
  }
}
const accountSignInFormat = new Intl.DateTimeFormat('fa-IR-u-ca-persian', {
  timeZone:'Asia/Tehran', dateStyle:'medium', timeStyle:'medium', hourCycle:'h23'
});
function renderAccounts(rows){
  const general=[], leadership=[];
  const bySignIn=rows.map((account,index)=>({account,index,signedInAt:Date.parse(account.last_sign_in_at)||0}))
    .sort((a,b)=>b.signedInAt-a.signedInAt);
  const latest=bySignIn[0];
  $('#lastAccountSignIn').textContent=latest?.signedInAt
    ? `آخرین ورود به سامانه — ${latest.account.name||latest.account.username||'حساب کاربری'}، ${accountSignInFormat.format(latest.signedInAt)} به وقت تهران`
    : 'هنوز ورودی ثبت نشده است.';
  for(const {account,index,signedInAt} of bySignIn){
    const initial=Boolean(account.leadership_title&&!account.password_issued&&['engineering_viewer','management','executive_viewer'].includes(account.role));
    const status=initial||(!account.password_issued&&account.must_change_password)?'رمز صادر نشده':account.active===false?'کارشناس بایگانی‌شده':
      account.must_change_password?'در انتظار تغییر رمز':account.role==='none'?'بدون دسترسی':'فعال';
    const action=accountPasswordButton(account,index,initial);
    const username=`<span dir="ltr">${esc(account.username||'—')}</span>`;
    const lastSignIn=signedInAt?esc(accountSignInFormat.format(signedInAt)):'ورود ثبت نشده';
    if(account.leadership_title){
      leadership.push([username,esc(account.name),esc(account.leadership_title),esc(ROLE_LABEL[account.role]||'بدون نقش'),status,lastSignIn,action]);
    }else{
      general.push([username,esc(ROLE_LABEL[account.role]||'بدون نقش'),esc(account.employee_no||'—'),
        esc([account.name,account.department].filter(Boolean).join(' — ')||'—'),status,lastSignIn,action]);
    }
  }
  $('#accountsTable').innerHTML=managementTable(
    ['نام کاربری','نقش','کد پرسنلی','نام / واحد','وضعیت ورود','آخرین ورود (تهران)','عملیات'],general,'حسابی ثبت نشده است.');
  $('#leadershipAccounts').innerHTML=managementTable(
    ['نام کاربری','نام','سمت','سطح دسترسی','وضعیت ورود','آخرین ورود (تهران)','عملیات'],leadership,'حسابی ثبت نشده است.');
}
async function issueAccountPassword(account,button,current){
  const dialog=$('#accountPasswordDialog');
  if(!current()||!account?.can_reset_password||accountPasswordBusy||dialog.open) return;
  const initial=Boolean(account.leadership_title&&!account.password_issued&&['engineering_viewer','management','executive_viewer'].includes(account.role));
  const prompt=initial?`رمز اولیه برای «${account.username}» صادر شود؟`:
    `رمز «${account.username}» بازنشانی شود؟ رمز قبلی باطل می‌شود و نشست‌های این حساب پایان می‌یابد.`;
  if(!confirm(prompt)) return;

  const msg=$('#accountPasswordMsg');
  msg.textContent='';
  accountPasswordBusy=true;
  button.disabled=true;
  try{
    const response=initial
      ? await rpc('kpi_leadership_credentials',{p_username:account.username})
      : await rpc('kpi_reset_account_password',{p_user_id:account.user_id});
    if(!current()) return;
    $('#accountPasswordUser').textContent=account.username;
    $('#accountTemporaryPassword').value=response.password;
    $('#accountCopyStatus').textContent='';
    dialog.dataset.signOut=String(account.is_self);
    dialog.showModal();
    if(!account.is_self) loadAccounts();
  }catch(e){
    if(current()) msg.textContent=e.message;
  }finally{
    accountPasswordBusy=false;
    button.disabled=false;
  }
}
function parseStaffBulk(text){
  const roles={expert:'expert',head:'head','کارشناس':'expert','رییس':'head','رییس دپارتمان':'head'};
  return String(text||'').split(/\r?\n/).map(line=>line.trim()).filter(Boolean).map(line=>{
    const parts=line.split(/[|,;\t]/).map(x=>x.trim());
    const employeeNo=asciiDigits(parts[0]||'').replace(/\D/g,'');
    const key=(parts[1]||'expert').toLowerCase();
    const role=roles[key]||null;
    return {employeeNo,role,error:!employeeNo?'کد پرسنلی وارد نشده':!role?'نقش نامعتبر':''};
  });
}
function renderStaffBulk(rows){
  if(!rows.length){ $('#staffBulkResult').innerHTML=emptyBox('خطی برای نمایش نیست.'); return; }
  $('#staffBulkResult').innerHTML=`<table><thead><tr><th>کد پرسنلی</th><th>نقش</th><th>نام کاربری / رمز اولیه</th><th>نتیجه</th></tr></thead><tbody>${rows.map(r=>`<tr><td class="ltr">${esc(r.employeeNo)}</td><td>${esc(ROLE_LABEL[r.role]||'—')}</td><td class="ltr">${r.ok?esc(r.employeeNo):'—'}</td><td>${r.error?`<span class="catalog-pill archived">${esc(r.error)}</span>`:r.ok?'<span class="catalog-pill">ساخته/به‌روزرسانی شد؛ تغییر رمز اجباری است</span>':'—'}</td></tr>`).join('')}</tbody></table>`;
}
async function createStaffAccounts(e){
  e.preventDefault();
  if(state.role!=='admin') return;
  const msg=$('#staffBulkMsg'), btn=$('#staffBulkCreate'), rows=parseStaffBulk($('#staffBulkList').value);
  if(!rows.length){msg.className='msg err';msg.textContent='فهرست کدها را وارد کنید.';return;}
  if(rows.some(r=>r.error)){msg.className='msg err';msg.textContent='کد یا نقش نامعتبر است؛ ابتدا خطوط را اصلاح کنید.';renderStaffBulk(rows);return;}
  if(!confirm(`${faN(rows.length)} حساب پرسنلی ساخته یا به‌روزرسانی شود؟`))return;
  btn.disabled=true;msg.className='msg';msg.textContent='در حال پردازش…';
  for(const row of rows){try{await rpc('kpi_provision_employee_account',{p_employee_no:row.employeeNo,p_role:row.role});row.ok=true;}catch(err){row.error=err.message;}}
  const ok=rows.filter(r=>r.ok).length;
  msg.className='msg '+(ok===rows.length?'ok':'err');msg.textContent=`${faN(ok)} از ${faN(rows.length)} حساب آماده شد. رمز اولیه برابر کد پرسنلی است؛ آن را فقط به صاحب حساب تحویل دهید.`;
  renderStaffBulk(rows);btn.disabled=false;loadAccounts();
}
async function createAccount(e){
  e.preventDefault();
  if(state.role!=='admin') return;
  const btn=$('#accCreate'), email=$('#accEmail').value.trim(), password=$('#accPass').value;
  const role=$('#accRole').value, no=asciiDigits($('#accEmployee').value).trim();
  if([...password].length<MIN_PASSWORD_LENGTH){ accMsg('رمز عبور باید حداقل ۶ کاراکتر باشد.',true); return; }
  if((role==='expert'||role==='head')&&!no){ accMsg('برای این نقش، کد پرسنلی فعال لازم است.',true); return; }
  btn.disabled=true; accMsg('در حال ساخت حساب…');
  try{
    await rpc('kpi_create_account',{p_email:email,p_password:password,p_role:role,p_employee_no:no||null});
    $('#newAccountForm').reset(); $('#accEmployeeLabel').hidden=true;
    accMsg(`حساب ${email} با نقش «${ROLE_LABEL[role]}» ساخته شد. رمز را به‌صورت خصوصی به فرد بدهید.`);
    loadAccounts();
  }catch(err){ accMsg(err.message,true); }
  finally{ btn.disabled=false; }
}

async function createAccountsBulk(e){
  e.preventDefault();
  if(state.role!=='admin') return;
  const btn=$('#bulkCreate'), msg=$('#bulkMsg');
  const parsed=parseBulk($('#bulkList').value);
  const bad=parsed.filter(r=>r.error);
  if(!parsed.length){ msg.className='msg err'; msg.textContent='لیستی وارد نشده است.'; return; }
  if(bad.length){ msg.className='msg err'; msg.textContent=`${faN(bad.length)} خط نامعتبر است؛ ابتدا آن‌ها را اصلاح کنید.`; renderBulkResult(parsed); return; }
  if(!confirm(`${faN(parsed.length)} حساب ساخته شود؟`)) return;
  btn.disabled=true; msg.className='msg'; msg.textContent='در حال ساخت حساب‌ها…';
  const results=[];
  for(const row of parsed){
    const password=row.password||randomPassword(12);
    try{
      await rpc('kpi_create_account',{p_email:row.email,p_password:password,p_role:row.role,p_employee_no:row.employeeNo||null});
      results.push({...row,ok:true,password:row.password?null:password});
    }catch(err){ results.push({...row,ok:false,error:err.message}); }
  }
  const ok=results.filter(r=>r.ok).length;
  msg.className='msg '+(ok===results.length?'ok':'err');
  msg.textContent=`${faN(ok)} از ${faN(results.length)} حساب ساخته شد. رمزهای ساخته‌شده فقط همین یک‌بار نمایش داده می‌شوند؛ همین حالا ذخیره یا چاپ کنید.`;
  renderBulkResult(results.map(r=>({...r,error:r.ok?null:r.error})));
  btn.disabled=false;
  loadAccounts();
}
function parseBulk(text){
  const roles={management:'management',engineering_viewer:'engineering_viewer',executive_viewer:'executive_viewer',admin:'admin','مدیریت':'management','ادمین':'admin'};
  return String(text||'').split(/\r?\n/).map(l=>l.trim()).filter(Boolean).map((line,i)=>{
    const parts=line.split(/[|,;\t]/).map(x=>x.trim());
    const email=(parts[0]||'').toLowerCase(), roleKey=(parts[1]||'').toLowerCase(), role=roles[roleKey]||roles[parts[1]]||null;
    const password=parts[2]||'';
    let error=null;
    if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) error='ایمیل نامعتبر';
    else if(!role) error='نقش مدیریتی یا ادمین را وارد کنید؛ حساب پرسنل را با کد بسازید.';
    else if(password&&[...password].length<MIN_PASSWORD_LENGTH) error='رمز کوتاه‌تر از ۶ کاراکتر';
    return {line:i+1,email,employeeNo:'',role,password,error};
  });
}
function renderBulkResult(rows){
  if(!rows.length){ $('#bulkResult').innerHTML=emptyBox('خطی برای نمایش نیست.'); return; }
  $('#bulkResult').innerHTML=`<table><thead><tr><th>#</th><th>ایمیل</th><th>کد پرسنلی</th><th>نقش</th><th>نتیجه</th><th>رمز اولیه</th></tr></thead><tbody>${
    rows.map(r=>`<tr><td>${r.line}</td><td class="ltr" dir="auto">${esc(r.email||'—')}</td><td class="ltr">${esc(r.employeeNo||'—')}</td><td>${esc(ROLE_LABEL[r.role]||'—')}</td><td>${r.error?`<span class="catalog-pill archived">${esc(r.error)}</span>`:r.ok?'<span class="catalog-pill">ساخته شد</span>':'—'}</td><td class="ltr">${r.ok?(r.password?`<b>${esc(r.password)}</b>`:'—'):'—'}</td></tr>`).join('')
  }</tbody></table>`;
}

let scoreRequest=0;
async function loadActivityScores(){
  const role=state.role,request=++scoreRequest;
  const current=()=>state.role===role&&request===scoreRequest;
  if(!['admin','management','head'].includes(role)) return;
  $('#scoreDepartmentLabel').hidden=role!=='admin';
  $('#scoresTable').innerHTML=emptyBox('در حال دریافت امتیازها…');
  try{
    const select=$('#scoreDepartment');
    if(role==='admin'&&!select.options.length){
      const departments=await rpc('kpi_catalog',{p_kind:'departments'});
      if(!current()) return;
      fillSelect('#scoreDepartment',[{v:'',t:'انتخاب واحد'},...departments.filter(d=>d.active).map(d=>({v:d.id,t:d.name}))],'');
    }
    const department=role==='admin'?Number(select.value):0;
    const scores=await rpc('kpi_activity_score_list',department?{p_department_id:department}:{});
    if(!current()) return;
    state.activityScores=scores;
    $('#scoreTitle').textContent=state.role==='head'?'تعیین Effort واحد':'تعیین Value فعالیت‌ها';
    $('#scoreScope').textContent=state.role==='head'
      ?`Effort فقط برای واحد «${state.deptScope?.departments?.join('، ')||'واحد شما'}» تغییر می‌کند؛ مقیاس ۱ تا ۱۰.`
      :state.role==='management'?'Value هر نوع فعالیت به‌صورت سراسری تنظیم می‌شود؛ مقیاس فعلی ۱ تا ۱۰ است. Effort را رییس هر واحد تعیین می‌کند.'
      :'Value برای همهٔ واحدهاست. برای تنظیم Effort، ابتدا واحد را انتخاب کنید.';
    renderActivityScores();
  }catch(e){if(current()) $('#scoresTable').innerHTML=emptyBox('دریافت فهرست امتیازها ناموفق بود: '+e.message);}
}
function renderActivityScores(){
  const term=$('#scoreSearch').value.trim().toLocaleLowerCase('fa');
  const rows=(state.activityScores||[]).filter(r=>!term||`${r.general_fa} ${r.specific_title||''}`.toLocaleLowerCase('fa').includes(term));
  if(!rows.length){$('#scoresTable').innerHTML=emptyBox('نوع فعالیتی با این جست‌وجو پیدا نشد.');return;}
  const canEffort=state.role==='head'||(state.role==='admin'&&Boolean(Number($('#scoreDepartment').value))),canValue=['management','admin'].includes(state.role);
  $('#scoresTable').innerHTML=`<p class="hint">${faN(rows.length)} نوع فعالیت</p><table><thead><tr><th>نوع فعالیت</th>${canEffort?'<th>Effort · ۱ تا ۱۰</th>':''}<th>Value · ۱ تا ۱۰</th></tr></thead><tbody>${rows.map(r=>{
    const title=r.specific_title?`${r.general_fa} — ${r.specific_title}`:r.general_fa;
    const effortCell=canEffort?`<div class="score-edit"><input type="number" min="1" max="10" step="1" id="effortScore-${r.activity_id}" value="${Number(r.effort_score)}"><button type="button" class="ghost" data-score-action="effort" data-score-id="${r.activity_id}">ذخیره</button></div>`:`<span>${faN(r.effort_score??'—')}</span>`;
    const valueCell=canValue?`<div class="score-edit"><input type="number" min="1" max="10" step="1" id="valueScore-${r.activity_id}" value="${Number(r.value_score)}"><button type="button" class="ghost" data-score-action="value" data-score-id="${r.activity_id}">ذخیره</button></div>`:`<span>${faN(r.value_score??'—')}</span>`;
    return `<tr><td dir="auto">${esc(title)}</td>${canEffort?`<td>${effortCell}</td>`:''}<td>${valueCell}</td></tr>`;
  }).join('')}</tbody></table>`;
}
async function saveActivityScore(kind,id){
  if(!['effort','value'].includes(kind))return;
  const role=state.role,field=kind==='effort'?'effort':'value';
  const input=$(`#${field}Score-${id}`),score=Number(input?.value),max=10;
  if(!Number.isInteger(score)||score<1||score>max){$('#scoreMsg').className='msg err';$('#scoreMsg').textContent=`امتیاز باید عدد صحیح بین ۱ تا ${faN(max)} باشد.`;return;}
  const buttons=document.querySelectorAll(`[data-score-action="${kind}"][data-score-id="${id}"]`);buttons.forEach(b=>b.disabled=true);
  $('#scoreMsg').className='msg';$('#scoreMsg').textContent='در حال ذخیره…';
  try{
    const payload=kind==='effort'?{p_activity_id:Number(id),p_effort_score:score}:{p_activity_id:Number(id),p_value_score:score};
    if(kind==='effort'&&role==='admin') payload.p_department_id=Number($('#scoreDepartment').value);
    await rpc(kind==='effort'?'kpi_set_activity_effort':'kpi_set_activity_value',payload);
    await Promise.all([loadActivityScores(),loadAll()]);
    if(role!=='expert')render();
    $('#scoreMsg').className='msg ok';$('#scoreMsg').textContent=kind==='effort'?'Effort این فعالیت برای واحد انتخاب‌شده ذخیره شد.':'Value این فعالیت ذخیره شد.';
  }catch(e){$('#scoreMsg').className='msg err';$('#scoreMsg').textContent=e.message;}
  finally{buttons.forEach(b=>b.disabled=false);}
}

let catalogRows=[],catalogSeq=0,catalogBusy=false;
function catMsg(text,error=false){const el=$('#catMsg');el.className='msg '+(error?'err':'ok');el.textContent=text;}
function setCatalogFields(){
  const kind=$('#catKind').value, isPerson=kind==='personnel',isProject=kind==='projects';
  for(const s of ['#catEmployeeField','#catDeptField']) $(s).hidden=!isPerson;
  for(const s of ['#catContractField','#catStakeField']) $(s).hidden=!isProject;
  $('#catStaffRoleField').hidden=!isPerson||state.role!=='secretary';
  $('#catEmployee').required=$('#catDept').required=isPerson;
  const head=state.role==='head';
  [...$('#catKind').options].forEach(o=>{ o.hidden=head&&o.value!=='personnel'; });
  if(head){
    $('#catKind').value='personnel';
    $('#catName').placeholder='نام و نام خانوادگی کارشناس';
    $('#catHeadNote').hidden=false;
  }
}
function renderCatalog(){
  const find=$('#catSearch').value.trim().toLocaleLowerCase('fa'), status=$('#catStatus').value;
  const manageStaffRole=state.role==='secretary'&&$('#catKind').value==='personnel';
  const rows=catalogRows.filter(x=>(status==='all'||(status==='active')===x.active)&&(!find||[x.name,x.employee_no,x.department,x.contract_no,x.stakeholder].some(a=>String(a||'').toLocaleLowerCase('fa').includes(find))));
  if(!rows.length){$('#catTable').innerHTML=emptyBox('موردی برای این فیلتر پیدا نشد.');return;}
  const body=rows.map((item,index)=>{
    const role=manageStaffRole?(ROLE_LABEL[item.staff_role]||'بدون حساب'):null;
    const details=[item.employee_no,item.department,item.contract_no,item.stakeholder,role].filter(Boolean).map(esc).join(' · ')||'—';
    const disabled=catalogBusy?' disabled':'';
    let actions=`<button type="button" class="ghost" data-cat-row="${index}"${disabled}>${item.active?'بایگانی':'بازیابی'}</button>`;
    if(manageStaffRole&&item.active){
      const label=item.staff_role==='head'?'تبدیل به کارشناس':'تعیین به‌عنوان رئیس واحد';
      actions+=` <button type="button" class="ghost" data-cat-role="${index}"${disabled}>${label}</button>`;
      if(!item.staff_role) actions+=` <button type="button" class="ghost" data-cat-create="${index}"${disabled}>تعریف حساب کارشناس</button>`;
    }
    const pill=`<span class="catalog-pill${item.active?'':' archived'}">${item.active?'فعال':'بایگانی‌شده'}</span>`;
    return `<tr><td dir="auto">${esc(item.name)}</td><td>${details}</td><td>${pill}</td><td>${actions}</td></tr>`;
  }).join('');
  $('#catTable').innerHTML=`<p class="hint">${faN(rows.length)} مورد</p><table><thead><tr><th>نام</th><th>مشخصات</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody>${body}</tbody></table>`;
  $('#catTable').querySelectorAll('[data-cat-role], [data-cat-create]').forEach(b=>b.onclick=()=>{
    const item=rows[b.dataset.catRole??b.dataset.catCreate];
    const role=b.hasAttribute('data-cat-create')||item.staff_role==='head'?'expert':'head';
    if(!confirm(`نقش «${item.name}» روی «${ROLE_LABEL[role]}» تنظیم شود؟`)) return;
    changeCatalog({p_kind:'personnel',p_action:'staff_role',p_id:item.id,p_meta:{staff_role:role}},'نقش ذخیره شد. حساب تازه با صدور رمز توسط ادمین فعال می‌شود.');
  });
  $('#catTable').querySelectorAll('[data-cat-row]').forEach(b=>b.onclick=()=>{
    const item=rows[b.dataset.catRow],kind=$('#catKind').value;
    if(item.active&&!confirm(`«${item.name}» بایگانی شود؟ گزارش‌های قبلی حذف نمی‌شوند.`)) return;
    changeCatalog({p_kind:kind,p_action:item.active?'archive':'restore',p_id:item.id},item.active?'مورد بایگانی شد؛ سوابق قبلی محفوظ است.':'مورد بازیابی شد.');
  });
}
async function loadCatalog(){
  if(!['admin','head','secretary'].includes(state.role)) return;
  if(state.role==='head') $('#catKind').value='personnel';
  const ticket=++catalogSeq, kind=$('#catKind').value;
  const role=state.role;
  $('#catAdd').disabled=true;
  $('#catTable').innerHTML=emptyBox('در حال دریافت فهرست…');
  catalogRows=[];setCatalogFields();
  try{
    const [list,deps,stakes]=await Promise.all([
      rpc('kpi_catalog',{p_kind:kind}),
      kind==='personnel'?rpc('kpi_catalog',{p_kind:'departments'}):Promise.resolve([]),
      kind==='projects'?rpc('kpi_catalog',{p_kind:'stakeholders'}):Promise.resolve([]),
    ]);
    if(ticket!==catalogSeq||state.role!==role) return;
    catalogRows=list;
    if(kind==='personnel'){
      fillSelect('#catDept',[{v:'',t:'انتخاب دپارتمان'},...deps.filter(x=>x.active).map(x=>({v:x.id,t:x.name}))],'');
      $('#catDept').disabled=role==='head';
      if(role==='head'&&deps.length===1) $('#catDept').value=String(deps[0].id);
    }
    if(kind==='projects') fillSelect('#catStake',[{v:'',t:'بدون ذینفع'},...stakes.filter(x=>x.active).map(x=>({v:x.id,t:x.name}))],'');
    renderCatalog();
  }catch(e){ if(ticket===catalogSeq&&state.role===role){catMsg(e.message,true);$('#catTable').innerHTML=emptyBox('دریافت فهرست ناموفق بود.');} }
  finally{if(ticket===catalogSeq) $('#catAdd').disabled=catalogBusy;}
}
async function changeCatalog(params,success){
  if(!['admin','head','secretary'].includes(state.role)||catalogBusy) return;
  const scope=state.demoScope, role=state.role;
  catalogBusy=true;$('#catKind').disabled=true;$('#catAdd').disabled=true;renderCatalog();catMsg('');
  try{
    await rpc('kpi_catalog',params);
    if(scope!==state.demoScope||state.role!==role)return;
    if(params.p_action==='add'){
      for(const s of ['#catName','#catEmployee','#catContract','#catDept','#catStake']) $(s).value='';
      $('#catStatus').value='all'; $('#catSearch').value='';
    }
    state.demoData=null;
    await loadCatalog();
    try{if(role!=='secretary'){await loadAll(); if(state.role!=='expert') render();}}
    catch(e){catMsg(success+' برای تازه‌کردن فرم‌ها، صفحه را بازخوانی کنید.',true);return;}
    if(scope===state.demoScope) catMsg(success);
  }catch(e){ if(scope===state.demoScope) catMsg(e.message,true); }
  finally{if(scope===state.demoScope){catalogBusy=false;$('#catKind').disabled=false;$('#catAdd').disabled=false;renderCatalog();}}
}
function submitCatalog(e){
  e.preventDefault();
  const kind=$('#catKind').value,meta={};
  if(kind==='personnel'){
    meta.employee_no=asciiDigits($('#catEmployee').value).trim();
    meta.department_id=Number($('#catDept').value)||null;
    if(state.role==='secretary') meta.staff_role=$('#catStaffRole').value;
  }
  if(kind==='projects'){meta.contract_no=$('#catContract').value.trim();meta.stakeholder_id=Number($('#catStake').value)||null;}
  changeCatalog({p_kind:kind,p_action:'add',p_name:$('#catName').value.trim(),p_meta:meta},'مورد جدید به فهرست اضافه شد.');
}

function askRejectionReason(name,title='بازگشت گزارش برای اصلاح'){
  $('#rejectReportTitle').textContent=title;
  const dialog=$('#rejectReportDialog'),form=$('#rejectReportForm'),input=$('#rejectReportReason');
  form.reset();
  dialog.returnValue='';
  $('#rejectReportName').textContent=name;
  dialog.showModal();
  return new Promise(resolve=>{
    form.onsubmit=event=>{
      event.preventDefault();
      if(input.value.trim()) dialog.close('reject');
      else input.focus();
    };
    dialog.addEventListener('close',()=>{
      resolve(dialog.returnValue==='reject'?input.value.trim():null);
      form.reset();
    },{once:true});
  });
}
function askQualityReason(warnings,exceptionRequired=false){
  $('#qualityTitle').textContent=exceptionRequired?'درخواست استثنای نفرساعت':'بازبینی ردیف فعالیت';
  $('#qualityConfirm').textContent=exceptionRequired?'ارسال درخواست به ادمین':'تأیید و ذخیره';
  $('#qualityInstructions').textContent=exceptionRequired?'دلیل را ثبت کنید. پس از تأیید ادمین، فعالیت به پیش‌نویس اضافه می‌شود.':'اگر ردیف درست است، دلیل ثبت آن را بنویسید.';
  const dialog=$('#qualityDialog'),form=$('#qualityForm'),reason=$('#qualityReason');
  $('#qualityWarnings').replaceChildren(...warnings.map(w=>{const li=document.createElement('li');li.textContent=w;return li;}));
  form.reset();reason.setCustomValidity('');
  return new Promise(resolve=>{
    let answer=null;
    dialog.onclose=()=>{form.onsubmit=null;dialog.onclose=null;reason.value='';resolve(answer);};
    form.onsubmit=e=>{
      e.preventDefault();const val=reason.value.trim();
      if(val.length<5){reason.setCustomValidity('حداقل ۵ کاراکتر توضیح بنویسید.');reason.reportValidity();return;}
      answer=val;dialog.close();
    };
    reason.oninput=()=>reason.setCustomValidity('');
    dialog.showModal(); reason.focus();
  });
}
async function reviewAndSave(entry){
  if(reportBusy) return;
  const scope=state.demoScope, period=reportPeriod(), entryId=editing;
  reportBusy=true;renderMyRows();reportMsg('در حال کنترل ردیف…');
  try{
    const check=await rpc('kpi_review_activity',{...period,p_id:entryId,p_entry:entry});
    if(scope!==state.demoScope||!state.role) return;
    if(check.errors.length) throw new Error(check.errors.join(' '));
    if(check.warnings.length){
      const reason=await askQualityReason(check.warnings,check.exception_required);
      if(scope!==state.demoScope||!state.role) return;
      if(!reason){reportMsg('ذخیره انجام نشد؛ ردیف را بررسی کنید.');return;}
      entry.quality_reason=reason;
    }
    if(check.exception_required){
      await rpc('kpi_request_hour_exception',{...period,p_id:entryId,p_entry:entry});
      if(scope!==state.demoScope) return;
      clearEntry();
      reportMsg('درخواست برای ادمین ارسال شد.');
      loadOwnHourRequests();
      return;
    }
    reportBusy=false;
    await runReport('save',{...period,p_id:entryId,p_entry:entry},'فعالیت در پیش‌نویس ذخیره شد.');
  }catch(e){ if(scope===state.demoScope) reportMsg(e.message,true); }
  finally{if(scope===state.demoScope){reportBusy=false;renderMyRows();}}
}

const HOUR_LIMIT_FIELDS=[
  ['row_warning','hourRowWarning'],['row_limit','hourRowLimit'],
  ['month_warning','hourMonthWarning'],['month_limit','hourMonthLimit']
];
const HOUR_REQUEST_STATES={pending:'در انتظار ادمین',approved:'تأیید و ثبت شد',rejected:'رد شد',cancelled:'لغو شد'};
let hourListRequest=0, hourFormRequest=0;
let hourSettings=null, hourSettingsBusy=false;
let recentHourRequests=null;

async function loadHourSettings(){
  const scope=state.demoScope;
  try{
    const limits=await rpc('kpi_hour_limits');
    if(scope!==state.demoScope) return;
    hourSettings=limits;
    $('#hourLimitsHint').textContent=
      `هشدار هر ردیف بالاتر از ${faN(limits.row_warning)} و سقف عادی تا ${faN(limits.row_limit)} نفرساعت · هشدار ماهانه بالاتر از ${faN(limits.month_warning)} و سقف عادی تا ${faN(limits.month_limit)} نفرساعت`;
    if(state.tab==='hours'){
      for(const [key,id] of HOUR_LIMIT_FIELDS) $('#'+id).value=limits[key];
      $('#hourSettingsSave').disabled=hourSettingsBusy;
    }
  }catch(e){
    if(scope===state.demoScope&&state.tab==='hours') $('#hourSettingsMsg').textContent=e.message;
  }
}
async function saveHourSettings(event){
  event.preventDefault();
  if(state.role!=='admin'||!hourSettings||hourSettingsBusy) return;
  const scope=state.demoScope, button=$('#hourSettingsSave'), msg=$('#hourSettingsMsg');
  const payload=Object.fromEntries(HOUR_LIMIT_FIELDS.map(([key,id])=>['p_'+key,$('#'+id).valueAsNumber]));
  hourSettingsBusy=button.disabled=true;
  msg.className='msg';
  msg.textContent='در حال ذخیره…';
  try{
    await rpc('kpi_hour_limits',payload);
    if(scope!==state.demoScope) return;
    await loadHourSettings();
    if(scope===state.demoScope){msg.className='msg ok';msg.textContent='آستانه‌های نفرساعت ذخیره شد.';}
  }catch(e){if(scope===state.demoScope){msg.className='msg err';msg.textContent=e.message;}}
  finally{if(scope===state.demoScope) hourSettingsBusy=button.disabled=false;}
}

async function loadOwnHourRequests(quiet=false){
  if(state.tab!=='form') return;
  const scope=state.demoScope, period=reportPeriod(), key=JSON.stringify(period);
  const list=$('#myHourRequests'), section=$('#myHourRequestSection'), request=++hourFormRequest;
  const current=()=>scope===state.demoScope&&request===hourFormRequest&&state.tab==='form'&&key===JSON.stringify(reportPeriod());
  if(!quiet){section.hidden=true;list.replaceChildren();}
  if(!period.p_employee) return;
  try{
    const rows=await rpc('kpi_hour_exceptions',period);
    if(!current()) return;
    const approved=rows.some(row=>row.state==='approved'&&recentHourRequests?.key===key&&recentHourRequests.pending.has(row.id));
    recentHourRequests={key,pending:new Set(rows.filter(row=>row.state==='pending').map(row=>row.id))};
    section.hidden=!rows.length;
    list.innerHTML=managementTable(['فعالیت','نفرساعت ردیف','جمع ماه هنگام درخواست','وضعیت','دلیل ادمین','عملیات'],
      rows.map(row=>[esc(row.activity),faN(row.hours),faN(row.month_hours),esc(HOUR_REQUEST_STATES[row.state]||'—'),
        esc(row.decision_reason||'—'),row.state==='pending'?`<button type="button" class="ghost" data-hour-cancel="${row.id}">لغو درخواست</button>`:'—']),
      'درخواستی برای این دوره وجود ندارد.');
    list.querySelectorAll('[data-hour-cancel]').forEach(button=>{
      button.onclick=async()=>{
        if(!current()||!confirm('درخواست لغو شود؟')) return;
        button.disabled=true;
        try{
          await rpc('kpi_decide_hour_exception',{p_id:Number(button.dataset.hourCancel),p_decision:'cancelled'});
          if(current()) loadOwnHourRequests();
        }catch(e){if(current()){reportMsg(e.message,true);button.disabled=false;}}
      };
    });
    if(approved){
      await loadAll();
      if(current()) renderMyRows();
    }
  }catch(e){
    if(current()&&!quiet){section.hidden=false;list.textContent=e.message;}
  }
}
async function loadAdminHourRequests(message=''){
  if(state.role!=='admin'||state.tab!=='hours') return;
  const scope=state.demoScope, request=++hourListRequest, list=$('#hourAdminRequests'), msg=$('#hourAdminMsg');
  const current=()=>scope===state.demoScope&&request===hourListRequest&&state.tab==='hours';
  msg.className='msg';
  msg.textContent='در حال دریافت درخواست‌ها…';
  list.replaceChildren();
  try{
    const rows=await rpc('kpi_hour_exceptions');
    if(!current()) return;
    msg.textContent=message;
    list.innerHTML=managementTable(['کارشناس','ماه','فعالیت','نفرساعت ردیف','جمع ماه هنگام درخواست','دلیل درخواست','توضیح فعالیت','تصمیم'],
      rows.map(row=>[
        esc(row.employee),esc(backupMonthLabel(row.period_year,row.period_month)),esc(row.activity),faN(row.hours),
        faN(row.month_hours),esc(row.reason),esc(row.notes||'—'),
        `<div class="drow"><button type="button" class="ghost" data-hour-request="${row.id}" data-decision="approved">تأیید و ثبت</button><button type="button" class="ghost" data-hour-request="${row.id}" data-decision="rejected">رد</button></div>`
      ]),'درخواست در انتظاری وجود ندارد.');
    for(const button of list.querySelectorAll('[data-hour-request]')){
      button.onclick=async()=>{
        if(!current()) return;
        const {hourRequest,decision}=button.dataset;
        const row=rows.find(row=>String(row.id)===hourRequest);
        const actions=button.parentElement.querySelectorAll('button');
        actions.forEach(control=>control.disabled=true);
        try{
          let reason=null;
          if(decision==='rejected') reason=await askRejectionReason(row.employee,'رد درخواست استثنای نفرساعت');
          else if(!confirm(`درخواست ${row.employee} تأیید و فعالیت در پیش‌نویس ثبت شود؟`)) return;
          if(!current()||(decision==='rejected'&&reason===null)) return;
          await rpc('kpi_decide_hour_exception',{p_id:row.id,p_decision:decision,p_reason:reason});
          if(current()) await loadAdminHourRequests(decision==='approved'?'فعالیت در پیش‌نویس ثبت شد.':'درخواست رد شد.');
        }catch(e){
          if(current()){msg.className='msg err';msg.textContent=e.message;}
        }finally{if(current()) actions.forEach(control=>control.disabled=false);}
      };
    }
  }catch(e){if(current()){msg.className='msg err';msg.textContent=e.message;}}
}

/* ================= هماهنگی و رویدادها ================= */
function syncFilters(){ // حفظ مقادیر بعد از reload
  $('#fMonth').value=String(state.month);
  $('#fDept').value=state.dept;
  closePersonFilter();
}

const adminMobileViewport=matchMedia('(max-width:768px)');
function labelAdminMobileTables(){
  document.querySelectorAll('.tblwrap table:not([data-mobile-layout]), .minitable table:not([data-mobile-layout])').forEach(table=>{
    const [header,...rows]=Array.from(table.rows);
    if(!header||!rows.length) return;
    const labels=Array.from(header.cells,cell=>cell.textContent.trim());
    if(!labels.length||!Array.from(header.cells).every(cell=>cell.tagName==='TH'&&cell.colSpan===1)
      ||!rows.every(row=>row.cells.length===labels.length&&Array.from(row.cells).every(cell=>cell.tagName==='TD'&&cell.colSpan===1&&cell.rowSpan===1))) return;

    table.dataset.mobileLayout='';
    table.setAttribute('role','table');
    for(const group of table.querySelectorAll('thead,tbody,tfoot')) group.setAttribute('role','rowgroup');
    header.dataset.mobileHeader='';
    header.setAttribute('role','row');
    Array.from(header.cells).forEach(cell=>cell.setAttribute('role','columnheader'));
    for(const row of rows){
      row.dataset.mobileRow='';
      row.setAttribute('role','row');
      Array.from(row.cells).forEach((cell,index)=>{
        cell.dataset.mobileLabel=labels[index];
        cell.setAttribute('role','cell');
      });
    }
  });
}

const adminMobileTables=new MutationObserver(labelAdminMobileTables);
function watchAdminMobileTables(){
  adminMobileTables.disconnect();
  if(state.role!=='admin'||!adminMobileViewport.matches) return;
  labelAdminMobileTables();
  adminMobileTables.observe($('#appRoot'),{childList:true,subtree:true});
}

function selectTab(tab){
  if(tab!==null&&!state.tabs.includes(tab)) return;
  document.querySelectorAll('.tab[data-tab]').forEach(b=>{
    b.classList.toggle('active',b.dataset.tab===tab);
    b.style.display=state.tabs.includes(b.dataset.tab)?'':'none';
  });
  document.querySelectorAll('.tabpane').forEach(p=>p.classList.toggle('active',p.id==='tab-'+tab));
  state.tab=tab;
  if(state.role==='admin') $('#adminSection').value=tab;
  $('#tab-no-permissions').classList.toggle('active',tab===null);
  $('#managementHero').hidden=tab!=='dash'||!officialManagement();
  $('#btnPrint').hidden=tab!=='dash'||!['admin','management','head'].includes(state.role);
  if(tab!=='dash') exitDemo();
  updateDemoUi();
  updateScopeNote();
  $('#filters').style.display=tab==='dash'||tab==='table'?'':'none';
  if(tab==='form'){
    updateDeadlineOverride();
    $('#monthlyBackup').hidden=state.role!=='admin';
    renderMyRows();
    loadReportDeadline(true);
    loadHourSettings();
    loadOwnHourRequests();
    loadRowReviewFeedback();
    documentReviewMatrix.load();
  }
  if(tab==='doc-matrix') documentReviewMatrix.load(true);
  if(tab==='leadership') openLeadershipReport();
  if(tab==='review') openHeadReview();
  if(tab==='catalog') {catMsg('');loadCatalog();}
  if(tab==='accounts') {accMsg('');loadAccounts();}
  if(tab==='access'){ $('#levelRole').disabled=false; loadLevelPermissions(); }
  if(tab==='hours'){ loadHourSettings(); loadAdminHourRequests(); }
  if(tab==='scores') {$('#scoreMsg').textContent='';loadActivityScores();}
}
// This is a presentation-only pilot. Use the signed-in employee, never the
// person selected in a report. No entry permissions or data change here.
function setupEntryMethods(access){
  const template=$('#entryMethodsTemplate');
  if(!template || !state.tabs.includes('form') ||
     !['expert','head'].includes(access.role) ||
     ![10,20].includes(access.employee_id)) return;
  const methods=template.content.firstElementChild.cloneNode(true);
  methods.querySelector('#manualEntry').addEventListener('click',()=>{
    const fields=$('#entryFields');
    const project=$('#eProjectPicker');
    fields.scrollIntoView({block:'center',behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'});
    (project.disabled ? fields : project).focus({preventScroll:true});
  });
  template.after(methods);
}
async function startApp(access=null){
  resetUi();
  access=access||await rpc('kpi_access');
  if(access?.must_change_password){
    state.mustChangePassword=true;
    state.leadershipPassword=access.leadership===true;
    state.passwordReset=access.password_reset===true;
    state.employeeNo=access.employee_no||session.username;
    $('#authScreen').style.display='none'; $('#appRoot').style.display='block';
    $('#appRoot').classList.add('force-password');
    $('#passwordTitle').textContent=state.passwordReset?'برای ادامه، رمز موقت را عوض کنید':'برای ادامه، رمز اولیه را عوض کنید';
    $('#savePassword').textContent=state.passwordReset?'ذخیره و ورود دوباره':'تغییر رمز و ادامه';
    $('#cancelPassword').hidden=true;
    $('#passwordMsg').textContent='برای امنیت حساب، پیش از دسترسی به سامانه یک رمز جدیدِ حداقل ۶ کاراکتری انتخاب کنید.';
    $('#passwordDialog').showModal();
    return;
  }
  if(baleEntry && await rpc('kpi_bale_pilot_access') !== true){
    throw new Error('این حساب به داشبورد مهندسی در بله دسترسی ندارد. با ادمین سامانه تماس بگیرید.');
  }
  if(!Object.hasOwn(ROLE_LABEL,access.role)) throw new Error('برای این حساب هنوز نقشی تعیین نشده است. با ادمین تماس بگیرید.');
  state.role=access.role; state.employeeId=access.employee_id; state.departmentId=access.department_id; state.employeeNo=access.employee_no||null;
  state.permissions=access.permissions||[];
  state.tabs=tabsForAccess(access);
  setupEntryMethods(access);
  $('#catSecretaryNote').hidden=state.role!=='secretary';
  if(state.role==='admin'){
    $('#appRoot').classList.add('is-admin');
    const buttons=Array.from(document.querySelectorAll('.tab[data-tab]'));
    fillSelect('#adminSection',state.tabs.map(v=>({v,t:buttons.find(button=>button.dataset.tab===v).textContent.trim()})));
    watchAdminMobileTables();
  }
  $('nav.tabs').classList.toggle('single-tab',state.tabs.length<=1);
  state.positionTitle=access.position_title;
  state.displayName=access.display_name;
  if(state.role==='admin'||state.tabs.includes('form')) await loadAll();
  if(state.role==='admin') render();
  else $('#loadState').textContent=ROLE_LABEL[state.role];
  selectTab(state.tabs[0]||null);
  showApp();
}
async function refreshAccessPolicy(){
  if(!session||!state.role||document.hidden) return;
  const scope=state.demoScope;
  try{
    const access=await rpc('kpi_access');
    if(scope!==state.demoScope) return;
    const permissions=access.permissions||[];
    if(access.role===state.role&&access.employee_id===state.employeeId&&access.department_id===state.departmentId&&
      permissions.length===state.permissions.length&&permissions.every(p=>state.permissions.includes(p))) return;
    showLogin();
    await startApp(access);
  }catch(e){
    if(scope!==state.demoScope&&state.role) return;
    if(!state.role){
      showLogin();
      $('#authMsg').textContent=e.message;
    }
  }
}
function resetUi(){
  $('#entryMethods')?.remove();
  window.resetAdminFeedback?.();
  documentReviewMatrix.reset();
  adminMobileTables.disconnect();
  $('#appRoot').classList.remove('is-admin');
  $('#catSecretaryNote').hidden=true;
  rowReviewFeedback={};
  rowReviewPeriod='';
  rowReviewReady=false;
  ++rowReviewRequest;
  ++hourListRequest;
  ++hourFormRequest;
  hourSettings=null;
  hourSettingsBusy=false;
  recentHourRequests=null;
  $('#hourSettingsForm').reset();
  $('#hourSettingsSave').disabled=true;
  for(const id of ['hourLimitsHint','hourSettingsMsg','hourAdminMsg','hourAdminRequests','myHourRequests']) $('#'+id).replaceChildren();
  $('#myHourRequestSection').hidden=true;
  ++leadershipRequest;
  ++levelRequest;
  levelSettings=null;
  $('#levelFields').replaceChildren();
  $('#levelMsg').textContent='';
  $('#reportRejection').hidden=true;
  $('#reportRejection').textContent='';
  if($('#rejectReportDialog').open) $('#rejectReportDialog').close();
  for(const id of ['leadershipPeriod','leadershipUnit','leadershipPerson','leadershipContent','leadershipAccounts','leadershipMsg','accountPasswordMsg','accountsTable','lastAccountSignIn']){
    document.getElementById(id).replaceChildren();
  }
  const credentials=$('#accountPasswordDialog');
  delete credentials.dataset.signOut;
  if(credentials.open) credentials.close();
  $('#accountTemporaryPassword').value='';
  Object.assign(state,{role:null,tabs:[],permissions:[],employeeId:null,departmentId:null,employeeNo:null,mustChangePassword:false,passwordReset:false,leadershipPassword:false,positionTitle:null,displayName:null,ready:false,tab:null,demo:false,demoData:null,realFilters:null,demoScope:Symbol(),projectLoad:null,deptScope:null,month:null,dept:'',person:'',logs:[],personnel:[],activities:[],activityScoreMap:[],activityScores:[],stakeholders:[],projects:[],submissions:[]});
  personOptions=[];
  closePersonFilter();
  $('#appRoot').classList.remove('force-password');
  $('#cancelPassword').hidden=false;
  $('#passwordTitle').textContent='تغییر رمز عبور';
  $('#savePassword').textContent='ذخیره و ورود دوباره';
  if($('#passwordDialog').open) $('#passwordDialog').close();
  ++headRequest;++overrideRequest;++scoreRequest;
  overrideStatus=null;
  $('#scoreDepartment').replaceChildren();
  $('#reviewYear').replaceChildren();
  $('#reviewReports').replaceChildren();
  $('#reviewMsg').textContent='';
  editing=null;reportBusy=false;
  deadlineStatus=null;deadlineSaving=false;reportSubmitReady=false;++deadlineRequest;
  $('#deadlineClear').disabled=false;
  $('#monthlyBackup').hidden=true;
  $('#downloadMonthlyBackup').disabled=$('#downloadMonthlyBackupWord').disabled=false;
  const backupMonthCount=$('#backupMonthCount');
  if(backupMonthCount){
    backupMonthCount.disabled=false;
    backupMonthCount.value='1';
  }
  $('#backupFeedback').textContent='';
  for(const id of ['deadlineSummary','deadlineCountdown','deadlineFeedback']) document.getElementById(id).textContent='';
  catalogSeq++;catalogRows=[];catalogBusy=false;$('#catKind').disabled=false;$('#catTable').textContent='';catMsg('');
  $('#catForm').reset();$('#catKind').value='personnel';$('#catStatus').value='all';$('#catSearch').value='';setCatalogFields();
  if($('#qualityDialog').open) $('#qualityDialog').close();
  printMetrics=null;managementReport=null;
  $('#managementOverview').hidden=true;
  $('#managementHero').hidden=true;
  $('#managementActionCount').hidden=true;
  $('#managementProjectSection').hidden=true;
  for(const id of ['managementMonth','managementPeriod','managementCoverage','managementActionCount','managementKpis','managementActions','managementUnits','managementTrend','managementProject','managementProjectTable']){
    document.getElementById(id).textContent='';
  }
  $('#printReport').removeAttribute('data-ready');$('#printReport').textContent='';
  for(const i of ['#priorityGrid','#portfolioSummary','#portfolioTable','#kpiHoursC']) $(i).textContent='';
  updateDemoUi();
  $('#demoMsg').textContent='';
  for(const sel of ['#tblWrap','#myRows','#loadState','#whoami','#eMsg','#roleMsg','#reportState']) $(sel).textContent='';
  document.querySelectorAll('.chart,.kpi-v,.kpi-d,.kpi-count').forEach(el=>el.textContent='');
  document.querySelectorAll('.tabpane').forEach(p=>p.classList.remove('active'));
  for(const s of ['#eHours','#eDocs','#eDay','#eMon','#eYearD','#eNotes','#eLetterNumber']) $(s).value='';
  $('#eNoLetterNumber').checked=false;
  syncLetterNumberField();
  fillSelect('#eSource',[{v:'',t:'انتخاب منبع ثبت'}],'');
  $('#roleForm').reset();
  $('#roleType').dispatchEvent(new Event('change'));
  $('#newAccountForm')?.reset(); $('#accountsTable').textContent=''; accMsg('');
  $('#scoresTable').textContent=''; $('#scoreMsg').textContent=''; $('#scoreSearch').value='';
  $('#bulkForm')?.reset(); $('#bulkResult').textContent=''; $('#bulkMsg').textContent='';
  $('#staffBulkForm')?.reset(); $('#staffBulkResult').textContent=''; $('#staffBulkMsg').textContent='';
  $('#scopeNote').hidden=true; $('#scopeNote').textContent='';
  $('#accEmployeeLabel').hidden=true; $('#catHeadNote').hidden=true; $('#catDept').disabled=false;
}

document.addEventListener('DOMContentLoaded', ()=>{
  if(baleEntry){
    document.body.dataset.entry='bale';
    document.title='داشبورد مهندسی در بله';
    $('#authTitle').textContent='داشبورد مهندسی در بله';
    $('#appTitle').textContent='داشبورد مهندسی';
    $('#baleEntryInfo').hidden=false;
  }
  document.querySelectorAll('[data-chart-view]').forEach(select=>{
    select.addEventListener('change',render);
  });
  document.querySelectorAll('.tab[data-tab]').forEach(b=>b.onclick=()=>selectTab(b.dataset.tab));
  $('#adminSection').onchange=e=>{
    selectTab(e.target.value);
    window.scrollTo(0,0);
  };
  adminMobileViewport.addEventListener('change',watchAdminMobileTables);
  $('#btnDemo').onclick=toggleDemo;
  $('#portfolioBy').onchange=()=>renderPortfolio();
  $('#catKind').onchange=()=>{$('#catForm').reset();$('#catSearch').value='';catMsg('');loadCatalog();};
  $('#catStatus').onchange=renderCatalog;
  $('#catSearch').oninput=renderCatalog;
  $('#catForm').onsubmit=submitCatalog;
  $('#qualityCancel').onclick=()=>$('#qualityDialog').close();
  $('#btnPrint').onclick=printReport;
  $('#managementProject').onchange=()=>renderManagementProject(portfolioForScope());
  $('#managementActions').onclick=event=>{
    const button=event.target.closest('[data-management-dept]');
    if(!button||!officialManagement()) return;
    state.dept=button.dataset.managementDept;
    state.person='';
    syncFilters();
    render();
    $('#managementUnits').scrollIntoView({block:'nearest'});
    $('#managementUnits').querySelector('table')?.focus({preventScroll:true});
  };
  window.addEventListener('afterprint',()=>{ $('#printReport').removeAttribute('data-ready'); $('#printReport').textContent=''; });
  $('#fMonth').onchange=e=>{ state.month=+e.target.value; render(); };
  $('#fDept').onchange=e=>{
    state.dept=e.target.value;
    if(officialManagement()&&state.dept&&state.person&&!state.personnel.some(p=>String(p.id)===state.person&&p.department.name_fa===state.dept)){
      state.person='';
      syncFilters();
    }
    render();
  };
  setupPersonFilter();
  $('#fReset').onclick=()=>{ state.dept=''; state.person=''; syncFilters(); render(); };
  setupReportPickers();
  const syncPickers=()=>syncReportPickers(!$('#eSubmit').disabled);
  $('#eProject').onchange=()=>{selectProjectStakeholder();syncPickers();};
  $('#eStake').onchange=syncPickers;
  $('#eSource').onchange=()=>{refreshActivities();syncPickers();};
  $('#eActivity').onchange=()=>{updateHint();syncPickers();};
  $('#eDocs').onchange=applySuggestedHours;
  documentReviewMatrix.bind();
  for(const sel of ['#ePerson','#eYear','#eMonth']) $(sel).onchange=()=>{
    clearEntry(); rowReviewReady=false; reportMsg(''); renderMyRows();
    if(sel!=='#ePerson') loadReportDeadline(true);
    updateDeadlineOverride();
    loadOwnHourRequests();
    loadRowReviewFeedback();
  };
  $('#downloadMonthlyBackup').onclick=()=>downloadMonthlyBackup('json');
  $('#downloadMonthlyBackupWord').onclick=()=>downloadMonthlyBackup('docx');
  $('#deadlineOverride').onclick=()=>{
    if(overrideStatus!==null) updateDeadlineOverride(!overrideStatus);
  };
  $('#deadlineForm').onsubmit=e=>{e.preventDefault();saveReportDeadline();};
  $('#deadlineClear').onclick=()=>{if(confirm('مهلت ارسال نهایی این دوره برداشته شود؟')) saveReportDeadline(true);};
  setInterval(renderReportDeadline,1000);
  setInterval(refreshAccessPolicy,30000);
  setInterval(()=>{if(!document.hidden) loadOwnHourRequests(true);},30000);
  setInterval(async()=>{
    if(document.hidden||state.role==='admin'||state.tab!=='form') return;
    loadReportDeadline();
    const {p_employee,p_year,p_month}=reportPeriod();
    if(!state.submissions.some(s=>s.employee_id===p_employee&&s.period_year===p_year&&
      s.period_month===p_month&&s.status==='pending_review')) return;
    try{
      const scope=state.demoScope;
      const data=await rpc('kpi_expert_form');
      if(scope!==state.demoScope||state.role==='admin'||state.tab!=='form'||state.employeeId!==p_employee) return;
      state.submissions=data.submissions;
      state.logs=data.logs;
      renderMyRows();
      loadRowReviewFeedback();
    }catch{ /* The next refresh retries without interrupting ongoing work. */ }
  },30000);
  document.addEventListener('visibilitychange',()=>{
    refreshAccessPolicy();
    if(!document.hidden&&state.role!=='admin'&&state.tab==='form') loadReportDeadline();
  });
  $('#reviewMonth').onchange=$('#reviewYear').onchange=$('#reviewRefresh').onclick=()=>loadHeadReports();
  $('#hourSettingsForm').onsubmit=saveHourSettings;
  $('#hourAdminRefresh').onclick=()=>loadAdminHourRequests();
  $('#eSubmit').onclick=submitLog;
  $('#eNoLetterNumber').onchange=syncLetterNumberField;
  $('#eCancelEdit').onclick=()=>{ clearEntry(); renderMyRows(); };
  $('#eSubmitMonth').onclick=()=>{
    const question=state.role==='head'?'گزارش شما ثبت نهایی شود؟':
      state.role==='admin'?'عملیات ثبت یا ارسال یکجا برای کارشناس انتخاب‌شده انجام شود؟':'همه فعالیت‌های آماده ارسال برای رئیس واحد فرستاده شوند؟';
    if(confirm(question)) runReport('submit',{});
  };
  $('#eReopen').onclick=()=>{
    if(confirm('گزارش به پیش‌نویس برگردد تا قابل اصلاح باشد؟')) runReport('reopen',{},'گزارش برای اصلاح باز شد.');
  };
  $('#roleType').onchange=()=>{
    const needsEmployee=['expert','head'].includes($('#roleType').value);
    $('#roleEmployeeLabel').hidden=$('#roleType').value==='none'||$('#roleType').value==='admin'; $('#roleEmployee').required=needsEmployee;
    if($('#roleEmployeeLabel').hidden) $('#roleEmployee').value='';
  };
  const accRoleChange=()=>{
    const needsEmployee=['expert','head'].includes($('#accRole').value);
    $('#accEmployeeLabel').hidden=$('#accRole').value==='admin'; $('#accEmployee').required=needsEmployee;
    if($('#accEmployeeLabel').hidden) $('#accEmployee').value='';
  };
  $('#accRole').onchange=accRoleChange; accRoleChange();
  $('#accPassGen').onclick=()=>{ $('#accPass').value=randomPassword(12); accMsg('رمز پیشنهادی ساخته شد؛ قبل از دادن به فرد، ذخیره‌اش کنید.'); };
  $('#newAccountForm').onsubmit=createAccount;
  $('#accRefresh').onclick=loadAccounts;
  $('#bulkForm').onsubmit=createAccountsBulk;
  $('#staffBulkForm').onsubmit=createStaffAccounts;
  $('#scoreSearch').oninput=renderActivityScores;
  $('#scoreRefresh').onclick=$('#scoreDepartment').onchange=loadActivityScores;
  $('#scoresTable').onclick=e=>{const b=e.target.closest('[data-score-action]');if(b)saveActivityScore(b.dataset.scoreAction,b.dataset.scoreId);};
  $('#bulkPreview').onclick=()=>{
    const rows=parseBulk($('#bulkList').value), bad=rows.filter(r=>r.error).length;
    $('#bulkMsg').className='msg '+(bad?'err':'ok');
    $('#bulkMsg').textContent=rows.length?`${faN(rows.length)} خط، ${faN(bad)} خط نامعتبر.`:'لیستی وارد نشده است.';
    renderBulkResult(rows.map(r=>({...r,error:r.error})));
  };
  $('#roleForm').onsubmit=async e=>{
    e.preventDefault();
    const role=$('#roleType').value, rawLogin=$('#roleEmail').value.trim(), codeLogin=asciiDigits(rawLogin), email=/^\d+$/.test(codeLogin)?codeLogin:rawLogin, msg=$('#roleMsg');
    if((role==='admin'||role==='none')&&!confirm('نقش انتخاب‌شده برای این حساب اعمال شود؟')) return;
    $('#roleSave').disabled=true; msg.textContent='';
    try{
      await rpc('kpi_set_role',{p_email:email,p_role:role,p_employee_no:asciiDigits($('#roleEmployee').value).trim()||null});
      msg.className='msg ok'; msg.textContent=role==='none'?'دسترسی حساب لغو شد.':'نقش حساب ذخیره شد.';
    }catch(e){ msg.className='msg err'; msg.textContent=e.message; }
    finally{ $('#roleSave').disabled=false; }
  };
  $('#btnLogout').onclick=logout;
  const accountPasswordDialog=$('#accountPasswordDialog');
  accountPasswordDialog.onclose=()=>{
    $('#accountTemporaryPassword').value='';
    if(accountPasswordDialog.dataset.signOut==='true'){
      delete accountPasswordDialog.dataset.signOut;
      logout();
    }
  };
  $('#accountCopyPassword').onclick=async()=>{
    const input=$('#accountTemporaryPassword'), status=$('#accountCopyStatus');
    try{
      await navigator.clipboard.writeText(input.value);
      status.textContent='رمز کپی شد.';
    }catch{
      input.select();
      status.textContent='رمز انتخاب شد. آن را کپی کنید.';
    }
  };
  fillSelect('#levelRole',LEVEL_ROLES.map(v=>({v,t:ROLE_LABEL[v]})),'expert');
  $('#levelRole').onchange=drawLevelPermissions;
  $('#levelRefresh').onclick=loadLevelPermissions;
  $('#levelForm').onsubmit=saveLevelPermissions;
  $('#rejectReportCancel').onclick=()=>$('#rejectReportDialog').close();
  $('#leadershipPeriod').onchange=()=>{ $('#leadershipPerson').value='';loadLeadershipReport(); };
  $('#leadershipUnit').onchange=()=>{ $('#leadershipPerson').value='';loadLeadershipReport(); };
  $('#leadershipPerson').onchange=loadLeadershipReport;
  const passwordDialog=$('#passwordDialog');
  $('#btnPassword').onclick=()=>{
    $('#passwordForm').reset(); $('#passwordMsg').textContent=''; passwordDialog.showModal();
  };
  $('#cancelPassword').onclick=()=>passwordDialog.close();
  passwordDialog.onclose=()=>$('#passwordForm').reset();
  passwordDialog.addEventListener('cancel',e=>{ if(state.mustChangePassword) e.preventDefault(); });
  $('#passwordForm').onsubmit=async e=>{
    e.preventDefault();
    const password=$('#newPass').value, msg=$('#passwordMsg'), button=$('#savePassword');
    if([...password].length<MIN_PASSWORD_LENGTH){ msg.textContent='رمز جدید باید حداقل ۶ کاراکتر باشد.'; return; }
    if((state.passwordReset||state.leadershipPassword)&&new TextEncoder().encode(password).length>72){msg.textContent='رمز جدید طولانی است.';return;}
    if(password!==$('#confirmPass').value){ msg.textContent='رمز جدید و تکرار آن یکسان نیستند.'; return; }
    if(!session || !session.access_token){ passwordDialog.close(); showLogin(); return; }
    button.disabled=true; msg.textContent='';
    const resetting=state.passwordReset;
    try{
      if(state.passwordReset) await rpc('kpi_finish_password_reset',{p_password:password});
      else await authFetch('user', {password}, 'PUT', session.access_token);
      if(state.mustChangePassword&&!resetting){
        if(state.leadershipPassword) await rpc('kpi_finish_leadership_password',{p_password:password});
        else await rpc('kpi_finish_first_login');
        state.mustChangePassword=false;
        passwordDialog.close();
        $('#appRoot').classList.remove('force-password');
        await startApp();
      }else{
        passwordDialog.close();
        await logout();
        $('#authMsg').className='msg ok';
        $('#authMsg').textContent='رمز تغییر کرد. با رمز جدید وارد شوید.';
      }
    }catch(e){ msg.textContent=resetting?e.message:state.mustChangePassword?'رمز ذخیره شد اما تکمیل فعال‌سازی انجام نشد؛ دوباره «تغییر رمز و ادامه» را بزنید. '+e.message:'تغییر رمز انجام نشد. اگر نشست منقضی شده است، دوباره وارد شوید.'; }
    finally{ button.disabled=false; }
  };

  const authPass = $('#authPass');
  const authPassToggle = $('#authPassToggle');
  const setPasswordVisible = visible => {
    authPass.type = visible ? 'text' : 'password';
    authPassToggle.setAttribute('aria-label', visible ? 'پنهان کردن رمز عبور' : 'نمایش رمز عبور');
  };
  authPassToggle.onclick = () => setPasswordVisible(authPass.type === 'password');

  $('#btnLogin').onclick=async ()=>{
    const msg=$('#authMsg'); msg.className='msg'; msg.textContent='…';
    if($('#btnLogin').disabled) return;
    $('#btnLogin').disabled=true;
    try{
      setPasswordVisible(false);
      await login($('#authEmail').value.trim(), authPass.value);
      authPass.value='';
      await startApp();
    }catch(e){ clearSession(); showLogin(); msg.className='msg err'; msg.textContent='❌ '+e.message; }
    finally{ $('#btnLogin').disabled=false; }
  };
  authPass.onkeydown=e=>{ if(e.key==='Enter') $('#btnLogin').click(); };

  // وب‌اپلیکیشن قابل نصب (PWA + Service Worker + راهنمای iOS)
  if('serviceWorker' in navigator){
    navigator.serviceWorker.register('./sw.js').catch(()=>{});
  }
  let deferredInstall = null;
  const installBtns = [$('#btnInstall'), $('#authInstallBtn')].filter(Boolean);
  const iosDialog = $('#iosInstallDialog');
  const isStandalone = () => window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  const isIosSafari = () => {
    const ua = navigator.userAgent || '';
    const isIos = /iphone|ipad|ipod/i.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    return isIos && /safari/i.test(ua) && !/crios|fxios|edgios|opios/i.test(ua);
  };
  const syncInstallButtons = () => {
    const show = !baleEntry && !isStandalone() && (Boolean(deferredInstall) || isIosSafari());
    installBtns.forEach(b => { b.hidden = !show; });
  };
  window.addEventListener('beforeinstallprompt', e => {
    e.preventDefault();
    deferredInstall = e;
    syncInstallButtons();
  });
  window.addEventListener('appinstalled', () => {
    deferredInstall = null;
    syncInstallButtons();
  });
  installBtns.forEach(btn => {
    btn.onclick = async () => {
      if(deferredInstall){
        deferredInstall.prompt();
        await deferredInstall.userChoice.catch(()=>null);
        deferredInstall = null;
        syncInstallButtons();
      } else if(isIosSafari() && iosDialog){
        iosDialog.showModal();
      }
    };
  });
  if($('#iosInstallClose') && iosDialog){
    $('#iosInstallClose').onclick = () => iosDialog.close();
  }
  syncInstallButtons();

  // راه‌انداز: بازیابی نشست قبلی یا نمایش صفحه ورود
  (async()=>{
    try{
      const ok=await restoreSession();
      if(ok){ await startApp(); }
      else { showLogin(); }
    }catch(e){ clearSession(); showLogin(); $('#authMsg').className='msg err'; $('#authMsg').textContent=e.message; }
  })();
});
