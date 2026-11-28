'use strict';

function zipWordParts(parts){
  const encoder=new TextEncoder();
  const table=Uint32Array.from({length:256},(_,i)=>{
    let crc=i;
    for(let bit=0;bit<8;bit++) crc=(crc>>>1)^((crc&1)?0xedb88320:0);
    return crc>>>0;
  });
  const chunks=[],directory=[];
  let offset=0,directoryLength=0;
  for(const [name,content] of Object.entries(parts)){
    const path=encoder.encode(name), data=encoder.encode(content);
    let crc=0xffffffff;
    for(const byte of data) crc=(crc>>>8)^table[(crc^byte)&255];
    crc=(crc^0xffffffff)>>>0;
    const local=new Uint8Array(30+path.length), localView=new DataView(local.buffer);
    localView.setUint32(0,0x04034b50,true);
    localView.setUint16(4,20,true);
    localView.setUint16(12,33,true);
    localView.setUint32(14,crc,true);
    localView.setUint32(18,data.length,true);
    localView.setUint32(22,data.length,true);
    localView.setUint16(26,path.length,true);
    local.set(path,30);
    const central=new Uint8Array(46+path.length), centralView=new DataView(central.buffer);
    centralView.setUint32(0,0x02014b50,true);
    centralView.setUint16(4,20,true);
    centralView.setUint16(6,20,true);
    centralView.setUint16(14,33,true);
    centralView.setUint32(16,crc,true);
    centralView.setUint32(20,data.length,true);
    centralView.setUint32(24,data.length,true);
    centralView.setUint16(28,path.length,true);
    centralView.setUint32(42,offset,true);
    central.set(path,46);
    chunks.push(local,data);
    directory.push(central);
    offset+=local.length+data.length;
    directoryLength+=central.length;
  }
  const end=new Uint8Array(22), endView=new DataView(end.buffer);
  endView.setUint32(0,0x06054b50,true);
  endView.setUint16(8,directory.length,true);
  endView.setUint16(10,directory.length,true);
  endView.setUint32(12,directoryLength,true);
  endView.setUint32(16,offset,true);
  return new Blob([...chunks,...directory,end],{type:'application/vnd.openxmlformats-officedocument.wordprocessingml.document'});
}

function createMonthlyBackupWord(backup,monthName,sources){
  const clean=value=>String(value??'—').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g,'')
    .replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;'}[c]));
  const numbers=new Intl.NumberFormat('fa-IR',{maximumFractionDigits:2});
  const formatNumber=value=>value==null?'—':numbers.format(value);
  const persianDate=new Intl.DateTimeFormat('fa-IR-u-ca-persian',{timeZone:'Asia/Tehran',dateStyle:'medium',timeStyle:'short'});
  const date=value=>value?persianDate.format(new Date(value)):'—';
  const scope=backup.references||{};
  const staff=new Map((scope.personnel||[]).map(row=>[row.id,row]));
  const departments=new Map((scope.departments||[]).map(row=>[row.id,row.name_fa]));
  const activities=new Map((scope.activities||[]).map(row=>[row.id,row.specific_title||row.general_fa]));
  const projects=new Map((scope.projects||[]).map(row=>[row.id,[row.name_fa,row.contract_no].filter(Boolean).join(' / ')]));
  const stakeholders=new Map((scope.stakeholders||[]).map(row=>[row.id,row.name_fa]));
  const staffName=id=>staff.get(id)?.name_en||`کارشناس ${id}`;
  const department=id=>departments.get(staff.get(id)?.department_id);
  const paragraph=(value,{bold=false,size=20,color='18383E'}={})=>{
    const lines=clean(value).split(/\r\n?|\n/);
    const content=lines.map(line=>`<w:t xml:space="preserve">${line}</w:t>`).join('<w:br/>');
    return `<w:p><w:pPr><w:bidi/><w:spacing w:after="55"/><w:jc w:val="right"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/>${bold?'<w:b/><w:bCs/>':''}<w:color w:val="${color}"/><w:sz w:val="${size}"/><w:szCs w:val="${size}"/><w:rtl/><w:lang w:bidi="fa-IR"/></w:rPr>${content}</w:r></w:p>`;
  };
  const table=(head,widths,rows)=>{
    if(!rows.length) return paragraph('برای این بخش رکوردی ثبت نشده است.');
    const width=widths.reduce((sum,value)=>sum+value,0);
    const row=(cells,header=false,detail=false)=>{
      const props=header?'<w:trPr><w:tblHeader/></w:trPr>':detail?'':'<w:trPr><w:cantSplit/></w:trPr>';
      return `<w:tr>${props}${cells.map((cell,i)=>
        `<w:tc><w:tcPr><w:tcW w:w="${detail?width:widths[i]}" w:type="dxa"/>${detail?`<w:gridSpan w:val="${head.length}"/>`:''}${header?'<w:shd w:fill="165451"/>':detail?'<w:shd w:fill="F0F6F4"/>':''}</w:tcPr>${paragraph(cell,{bold:header,size:18,color:header?'FFFFFF':'18383E'})}</w:tc>`
      ).join('')}</w:tr>`;
    };
    const borders=['top','left','bottom','right','insideH','insideV'].map(side=>`<w:${side} w:val="single" w:sz="4" w:color="CBDAD7"/>`).join('');
    return `<w:tbl><w:tblPr><w:bidiVisual/><w:tblW w:w="${width}" w:type="dxa"/><w:tblBorders>${borders}</w:tblBorders><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>${widths.map(w=>`<w:gridCol w:w="${w}"/>`).join('')}</w:tblGrid>${row(head,true)}${rows.map(({cells,details})=>row(cells)+ (details?row([details],false,true):'')).join('')}</w:tbl>`;
  };
  const labels={draft:'پیش‌نویس',submitted:'ارسال نهایی',missing:'گزارش ثبت نشده'};
  const reports=backup.monthly_submissions.map(row=>({cells:[
    staffName(row.employee_id),department(row.employee_id),labels[row.status]||row.status,date(row.submitted_at)
  ]}));
  const logs=backup.activity_logs.map(row=>{
    const details=[
      ['تاریخ نامه (میلادی)',row.letter_date],['تاریخ پاسخ (میلادی)',row.response_date],
      ['مدت پاسخ (روز)',row.response_days==null?null:formatNumber(row.response_days)],
      ['توضیحات',row.notes],['یادداشت کنترل کیفیت',row.quality_reason]
    ].filter(([,value])=>value!=null&&value!=='').map(([label,value])=>`${label}: ${value}`).join('\n');
    return {cells:[
      staffName(row.employee_id),department(row.employee_id),sources[row.source]||row.source,
      activities.get(row.activity_id)||row.activity_id,projects.get(row.project_id),stakeholders.get(row.stakeholder_id),
      formatNumber(row.hours),formatNumber(row.doc_count)
    ],details};
  });
  const year=numbers.format(backup.period_year).replace(/٬/g,'');
  const body=paragraph(`پشتیبان گزارش مهندسی | ${monthName} ${year}`,{bold:true,size:34})+
    paragraph(`زمان تهیه: ${date(backup.exported_at)} · مهلت ارسال: ${date(backup.report_deadline?.deadline_at)} · به وقت تهران`)+
    paragraph(`تعداد فعالیت‌ها: ${formatNumber(logs.length)} · تعداد گزارش‌ها: ${formatNumber(reports.length)}`)+
    paragraph('وضعیت گزارش کارشناسان',{bold:true,size:24})+
    table(['کارشناس','واحد','وضعیت','زمان ارسال نهایی'],[3250,2800,2200,3850],reports)+
    paragraph('فعالیت‌های ثبت‌شده',{bold:true,size:24})+
    table(['کارشناس','واحد','منبع','فعالیت','طرح / پروژه','ذی‌نفع','نفرساعت','تعداد'],
      [2050,1450,1300,2700,1900,1250,800,650],logs);
  const wordNamespace='http://schemas.openxmlformats.org/wordprocessingml/2006/main';
  return zipWordParts({
    '[Content_Types].xml':'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    '_rels/.rels':'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
    'word/document.xml':`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="${wordNamespace}"><w:body>${body}<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/><w:pgMar w:top="850" w:right="850" w:bottom="850" w:left="850" w:header="300" w:footer="300" w:gutter="0"/><w:bidi/></w:sectPr></w:body></w:document>`
  });
}
