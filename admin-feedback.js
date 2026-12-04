'use strict';

(() => {
  const dialog = $('#adminFeedbackDialog');
  const form = $('#adminFeedbackForm');
  const list = $('#adminFeedbackList');
  const feedback = $('#adminFeedbackStatus');
  const more = $('#adminFeedbackMore');
  const refresh = $('#adminFeedbackRefresh');
  const send = $('#adminFeedbackSend');
  const labels = {opinion:'نظر',suggestion:'پیشنهاد',criticism:'انتقاد'};
  const dateFormat = new Intl.DateTimeFormat('fa-IR',{dateStyle:'medium',timeStyle:'short',timeZone:'Asia/Tehran'});
  let cursor = null;
  let request = 0;
  let dialogVersion = 0;
  let busy = false;

  function status(message='',error=false){
    feedback.textContent=message;
    feedback.classList.toggle('err',error);
  }

  function element(tag,text,cls){
    const node=document.createElement(tag);
    if(text) node.textContent=text;
    if(cls) node.className=cls;
    return node;
  }

  function dateText(value){
    const date=new Date(value);
    return Number.isNaN(date.getTime())?'':dateFormat.format(date);
  }

  function renderMessage(message,admin){
    const card=element('article','','admin-feedback-message');
    const title=element('h3',labels[message.kind]||'پیام');
    const who=admin?[message.sender_label,ROLE_LABEL[message.sender_role]||message.sender_role]:[];
    const meta=element('p',[...who,dateText(message.created_at)].filter(Boolean).join(' · '),'hint');
    card.append(title,meta,element('p',message.message,'admin-feedback-text'));
    if(message.reply!==null){
      const reply=element('div','','admin-feedback-reply');
      reply.append(element('strong','پاسخ ادمین'),element('p',message.reply,'admin-feedback-text'),
        element('p',dateText(message.replied_at),'hint'));
      card.append(reply);
    }else if(admin){
      const replyForm=element('form','','admin-feedback-reply');
      const label=element('label','پاسخ ادمین');
      const field=element('textarea');
      field.rows=2;
      field.maxLength=2000;
      field.required=true;
      label.append(field);
      const button=element('button','ارسال پاسخ','ghost');
      const result=element('p','','msg');
      result.setAttribute('role','status');
      replyForm.append(label,button,result);
      replyForm.addEventListener('submit',async event=>{
        event.preventDefault();
        const answer=field.value.trim();
        if(!answer){result.textContent='متن پاسخ را وارد کنید.';return;}
        const version=dialogVersion,scope=state.demoScope;
        const current=()=>version===dialogVersion&&scope===state.demoScope&&dialog.open;
        field.disabled=button.disabled=true;
        try{
          await rpc('kpi_feedback_reply',{p_id:message.id,p_reply:answer});
          if(!current())return;
          const reply=element('div','','admin-feedback-reply');
          reply.append(element('strong','پاسخ ادمین'),element('p',answer,'admin-feedback-text'));
          replyForm.replaceWith(reply);
          status('پاسخ ثبت شد.');
          await loadMessages();
        }catch(error){
          if(current()){
            result.className='msg err';
            result.textContent=error.message;
          }
        }finally{
          field.disabled=button.disabled=false;
        }
      });
      card.append(replyForm);
    }else{
      card.append(element('p','در انتظار پاسخ ادمین','hint'));
    }
    return card;
  }

  async function loadMessages(append=false){
    const token=++request,version=dialogVersion,scope=state.demoScope;
    const current=()=>token===request&&version===dialogVersion&&scope===state.demoScope&&dialog.open;
    refresh.disabled=more.disabled=true;
    list.setAttribute('aria-busy','true');
    try{
      const result=await rpc('kpi_feedback_list',{p_before:append?cursor:null});
      if(!current())return;
      const messages=result?.messages;
      if(!Array.isArray(messages)) throw new Error('دریافت پیام‌ها ممکن نشد.');
      if(!append) list.replaceChildren();
      const admin=state.role==='admin';
      if(messages.length===0&&!append) list.append(element('p','هنوز پیامی ثبت نشده است.','hint'));
      messages.forEach(message=>list.append(renderMessage(message,admin)));
      cursor=result.next_cursor||null;
      more.hidden=!cursor;
    }catch(error){
      if(current()) status(error.message,true);
    }finally{
      if(current()){
        refresh.disabled=more.disabled=false;
        list.removeAttribute('aria-busy');
      }
    }
  }

  function resetFeedback(){
    ++dialogVersion;
    ++request;
    cursor=null;
    busy=false;
    form.reset();
    list.replaceChildren();
    list.removeAttribute('aria-busy');
    status();
    more.hidden=true;
    more.disabled=refresh.disabled=send.disabled=false;
  }

  window.resetAdminFeedback=()=>{
    if(dialog.open)dialog.close();
    resetFeedback();
  };
  dialog.addEventListener('close',()=>{
    if(!dialog.open)resetFeedback();
  });
  $('#btnAdminFeedback').addEventListener('click',()=>{
    if(!session||!state.role||state.mustChangePassword||dialog.open)return;
    resetFeedback();
    $('#adminFeedbackListTitle').textContent=state.role==='admin'?'صندوق پیام‌ها':'پیام‌های من و پاسخ‌ها';
    dialog.showModal();
    loadMessages();
  });
  $('#adminFeedbackClose').addEventListener('click',()=>dialog.close());
  refresh.addEventListener('click',()=>{status();loadMessages();});
  more.addEventListener('click',()=>{if(cursor)loadMessages(true);});
  form.addEventListener('submit',async event=>{
    event.preventDefault();
    if(busy)return;
    const kind=$('#adminFeedbackKind').value;
    const message=$('#adminFeedbackText').value.trim();
    if(!labels[kind]||!message){status('نوع پیام و متن آن را وارد کنید.',true);return;}
    const version=dialogVersion,scope=state.demoScope;
    const current=()=>version===dialogVersion&&scope===state.demoScope&&dialog.open;
    busy=send.disabled=true;
    status();
    try{
      await rpc('kpi_feedback_send',{p_kind:kind,p_message:message});
      if(!current())return;
      form.reset();
      status('پیام برای ادمین ثبت شد.');
      await loadMessages();
    }catch(error){
      if(current()) status(error.message,true);
    }finally{
      if(current()) busy=send.disabled=false;
    }
  });
})();
