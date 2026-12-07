(() => {
  'use strict';
  const STORAGE_KEY = 'axiomhive.workflow.v1';
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const now = () => new Date().toISOString();
  const id = () => `TASK-${new Date().toISOString().slice(0,10).replaceAll('-','')}-${Math.random().toString(36).slice(2,7).toUpperCase()}`;
  const lines = value => value.split('\n').map(item => item.trim()).filter(Boolean);
  const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
  const fmt = value => new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(new Date(value));
  const initialState = {tasks:[], events:[]};
  let state = loadState();
  let activeFilter = 'all';
  let toastTimer;
  function loadState(){
    try { const parsed = JSON.parse(localStorage.getItem(STORAGE_KEY)); if(parsed && Array.isArray(parsed.tasks) && Array.isArray(parsed.events)) return parsed; }
    catch (error) { console.warn('Local workflow data could not be read.', error); }
    return structuredClone(initialState);
  }
  function persist(){ try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); } catch (error) { notify('Browser storage is unavailable; changes may not persist.'); console.error(error); } }
  function record(type, task, detail){
    state.events.unshift({id:`EV-${Math.random().toString(36).slice(2,9).toUpperCase()}`,type,taskId:task?.id || null,detail,at:now()});
    state.events = state.events.slice(0,250); persist();
  }
  function notify(message){ const toast=$('#toast'); toast.textContent=message; toast.classList.add('show'); clearTimeout(toastTimer); toastTimer=setTimeout(()=>toast.classList.remove('show'),3200); }
  function statusLabel(status){ return ({review:'Needs review',approved:'Approved',completed:'Completed',stopped:'Stopped',failed:'Failed'})[status] || 'Draft'; }
  function statusClass(status){return `status-${status === 'review'?'review':status}`;}
  function updateStats(){
    $('#stat-open').textContent=state.tasks.filter(t=>!['completed','stopped','failed'].includes(t.status)).length;
    $('#stat-approval').textContent=state.tasks.filter(t=>t.status==='review' && t.stage>=1).length;
    $('#stat-completed').textContent=state.tasks.filter(t=>t.status==='completed').length;
    $('#stat-events').textContent=state.events.length;
    $('#nav-task-count').textContent=state.tasks.length;
  }
  function renderTasks(){
    const query=$('#task-search').value.trim().toLowerCase();
    const tasks=[...state.tasks].filter(t=>{
      const text=`${t.id} ${t.objective} ${t.targets.join(' ')}`.toLowerCase();
      const byFilter=activeFilter==='all'||(activeFilter==='review'&&['review','draft'].includes(t.status))||(activeFilter==='approved'&&t.status==='approved')||(activeFilter==='completed'&&t.status==='completed');
      return byFilter&&text.includes(query);
    });
    const list=$('#task-list');
    if(!tasks.length){list.innerHTML=`<div class="empty-state"><strong>${state.tasks.length?'No matching tasks':'Your task queue is clear'}</strong><p>${state.tasks.length?'Try another search or filter.':'Create a scoped task to start the review workflow.'}</p>${state.tasks.length?'':'<button class="button button-primary" data-empty-create type="button">＋ Create first task</button>'}</div>`; const b=$('[data-empty-create]',list); if(b)b.addEventListener('click',()=>$('#task-dialog').showModal());return;}
    list.innerHTML=tasks.map(t=>`<article class="task-card"><div><div class="task-title-row"><span class="task-title">${escapeHtml(t.objective)}</span><span class="task-id">${escapeHtml(t.id)}</span><span class="status-pill ${statusClass(t.status)}">${escapeHtml(statusLabel(t.status).toUpperCase())}</span></div><p class="task-summary">Scope: ${escapeHtml(t.targets.join(', '))} · ${escapeHtml(t.permitted.join(', '))}</p><div class="task-meta"><span>◷ ${escapeHtml(fmt(t.createdAt))}</span><span>▧ Stage ${Math.min(t.stage+1,7)} of 7 · ${escapeHtml(stageName(t.stage))}</span></div></div><div class="task-actions"><button class="small-button" data-open="${escapeHtml(t.id)}" type="button">Review task →</button></div></article>`).join('');
    $$('[data-open]',list).forEach(button=>button.addEventListener('click',()=>openTask(button.dataset.open)));
  }
  const stageNames=['Request validation','Plan & impact review','Human approval','Pre-execution checks','Controlled execution','Verification & recovery','Closeout'];
  function stageName(stage){return stageNames[Math.min(stage,6)]||stageNames[0];}
  function renderAudit(limit=5){
    const list=$('#audit-list'); const events=state.events.slice(0,limit);
    list.innerHTML=events.length?events.map(e=>`<div class="audit-row"><span class="audit-marker"></span><div class="audit-copy"><strong>${escapeHtml(e.type)}</strong><small>${escapeHtml(e.detail)}${e.taskId?` · ${escapeHtml(e.taskId)}`:''}</small></div><span class="audit-time">${escapeHtml(fmt(e.at))}</span></div>`).join(''):'<div class="empty-state"><strong>No audit events yet</strong><p>Task creation and review activity will appear here.</p></div>';
  }
  function render(){updateStats();renderTasks();renderAudit();}
  function listSection(title,items){return `<section class="detail-section"><h3>${escapeHtml(title)}</h3>${items.length?`<ul>${items.map(item=>`<li>${escapeHtml(item)}</li>`).join('')}</ul>`:'<p>Not provided.</p>'}</section>`;}
  function openTask(taskId){
    const task=state.tasks.find(t=>t.id===taskId); if(!task)return;
    const dialog=$('#detail-dialog'); const done=Math.min(task.stage,7);
    let controls='';
    if(task.status==='review'&&task.stage===1){controls=`<button class="button button-quiet" data-action="reject">Reject request</button><button class="button button-primary" data-action="plan">Confirm plan reviewed</button>`;}
    else if(task.status==='review'&&task.stage===2){controls=`<div class="approval-grid"><label>Approver identity<input class="detail-input" id="approver" autocomplete="name" placeholder="Name / role"></label><label>Approval signature or equivalent<input class="detail-input" id="signature" placeholder="Type approval phrase"></label><label class="wide">Exact approved scope<input class="detail-input" id="approved-scope" value="${escapeHtml(task.targets.join(', '))}" aria-label="Exact approved scope"></label></div><button class="button button-quiet" data-action="reject">Reject request</button><button class="button button-primary" data-action="approve">Record local approval</button>`;}
    else if(task.status==='approved'&&task.stage===3){controls=`<button class="button button-quiet" data-action="stop">Stop task</button><button class="button button-primary" data-action="prechecks">Record preconditions verified</button>`;}
    else if(task.status==='approved'&&task.stage===4){controls=`<div class="review-warning"><strong>Simulation only:</strong> The steps below are not executed. This records a demo outcome only.</div><button class="button button-quiet" data-action="stop">Stop task</button><button class="button button-primary" data-action="simulate">Record simulated action results</button>`;}
    else if(task.status==='approved'&&task.stage===5){controls=`<button class="button button-quiet" data-action="stop">Stop task</button><button class="button button-primary" data-action="verify">Record acceptance criteria reviewed</button>`;}
    else if(task.status==='approved'&&task.stage===6){controls=`<label class="signoff-label">Operator closeout sign-off<input class="detail-input" id="closeout-operator" placeholder="Name / role"></label><button class="button button-primary" data-action="closeout">Sign off & close task</button>`;}
    else if(['completed','stopped','failed'].includes(task.status)){controls=`<button class="button button-quiet" data-action="delete">Delete local record</button>`;}
    else if(task.status==='review'&&task.stage===0){controls=`<button class="button button-quiet" data-action="reject">Reject request</button><button class="button button-primary" data-action="validate">Validate required fields</button>`;}
    const approval=task.approval?`<p><b>Approver:</b> ${escapeHtml(task.approval.identity)} · ${escapeHtml(fmt(task.approval.time))}</p><p><b>Approved scope:</b> ${escapeHtml(task.approval.scope)}</p><p><b>Local approval record:</b> ${escapeHtml(task.approval.signature)}</p>`:'';
    $('#detail-content').innerHTML=`<div class="detail-top"><div><div class="eyebrow">${escapeHtml(task.id)} · WORKFLOW REVIEW</div><h2>${escapeHtml(task.objective)}</h2><span class="status-pill ${statusClass(task.status)}">${escapeHtml(statusLabel(task.status).toUpperCase())}</span></div><button class="detail-close" data-close aria-label="Close">×</button></div><div class="workflow-steps">${stageNames.map((_,i)=>`<span class="workflow-step ${i<done?'done':''}"></span>`).join('')}</div><div class="detail-section"><h3>Current stage</h3><p>${escapeHtml(stageName(task.stage))} · ${escapeHtml(task.status==='completed'?'Operator sign-off recorded':task.status==='stopped'?'Execution halted':task.status==='failed'?'Task failed':'Human review required')}</p></div><div class="detail-section"><h3>Authorized scope</h3><p><b>Targets:</b> ${escapeHtml(task.targets.join(', '))}</p><p><b>Permitted actions:</b> ${escapeHtml(task.permitted.join(', '))}</p><p><b>Excluded targets:</b> ${escapeHtml(task.excluded.join(', '))}</p><p><b>Authorization reference:</b> ${escapeHtml(task.authorization)}</p></div>${listSection('Preconditions',task.preconditions)}${listSection('Acceptance criteria',task.acceptance)}${listSection('Proposed actions · ordered',task.actions)}${listSection('Risks & safety controls',task.risks)}<div class="detail-section"><h3>Recovery plan</h3><p><b>Rollback actions:</b> ${escapeHtml(task.rollback)}</p><p><b>Rollback authority:</b> ${escapeHtml(task.rollbackAuthority)}</p><p><b>Rollback verification:</b> ${escapeHtml(task.rollbackVerification)}</p><p><b>Stop conditions:</b> ${escapeHtml(task.stopConditions.join('; '))}</p></div>${approval?`<div class="detail-section"><h3>Approval record · local acknowledgement only</h3>${approval}</div>`:''}${task.outcome?`<div class="detail-section"><h3>Verification record</h3><p>${escapeHtml(task.outcome)}</p></div>`:''}<div class="detail-actions">${controls}</div>`;
    dialog.showModal();
    $$('[data-close]',dialog).forEach(b=>b.addEventListener('click',()=>dialog.close()));
    $$('[data-action]',dialog).forEach(b=>b.addEventListener('click',()=>handleAction(b.dataset.action,task.id)));
  }
  function handleAction(action,taskId){
    const task=state.tasks.find(t=>t.id===taskId);if(!task)return;
    if(action==='validate'){task.stage=1;record('Request validated',task,'Required fields are present; authorization is asserted, not independently verified.');notify('Request fields validated. Plan review is next.');}
    if(action==='plan'){task.stage=2;record('Plan presented and reviewed',task,'Operator acknowledged the plan, impacts, risks, and recovery procedure.');notify('Plan review recorded. Human approval is required.');}
    if(action==='approve'){
      const identity=$('#approver').value.trim(),signature=$('#signature').value.trim(),scope=$('#approved-scope').value.trim();
      if(!identity||!signature||scope!==task.targets.join(', ')){notify('Enter approver, approval phrase, and the exact listed scope.');return;}
      task.approval={identity,signature,scope,time:now(),status:'approved-local-demo'};task.status='approved';task.stage=3;
      record('Local human approval recorded',task,`${identity} acknowledged the exact displayed scope; authentication is not provided by this demo.`);notify('Local approval recorded. No external action will run.');
    }
    if(action==='prechecks'){task.stage=4;record('Pre-execution checks recorded',task,'Operator marked task-specific preconditions as checked. This demo cannot verify external state.');notify('Preconditions marked reviewed. Next step is simulation only.');}
    if(action==='simulate'){task.stage=5;record('Simulated action results recorded',task,'No tool or command was invoked; no external system or device was changed.');notify('Simulation recorded. Review acceptance criteria next.');}
    if(action==='verify'){task.stage=6;record('Acceptance criteria reviewed',task,'Operator recorded review; evidence is not independently verified by this prototype.');task.outcome='Acceptance criteria review recorded locally; evidence and result require independent operator verification.';notify('Verification review recorded. Operator closeout is required.');}
    if(action==='closeout'){
      const operator=$('#closeout-operator').value.trim();if(!operator){notify('Enter an operator name or role to sign off.');return;}
      task.status='completed';task.stage=7;task.closedAt=now();task.outcome+=` Closeout sign-off: ${operator} at ${fmt(task.closedAt)}.`;
      record('Operator closeout sign-off',task,`${operator} signed off the local prototype record.`);notify('Task closed in this local demo.');
    }
    if(action==='stop'){task.status='stopped';task.stage=7;task.outcome='Stopped by operator in local prototype; no external action was executed.';record('Task stopped',task,'Operator halted the workflow; no external changes were made.');notify('Task stopped and recorded.');}
    if(action==='reject'){task.status='failed';task.stage=7;task.outcome='Request rejected by operator before any external action.';record('Request rejected',task,'Rejected before any simulated execution.');notify('Request rejected and recorded.');}
    if(action==='delete'){state.tasks=state.tasks.filter(t=>t.id!==task.id);record('Local task record deleted',task,'Removed from this browser only.');notify('Local task record deleted.');}
    persist();$('#detail-dialog').close();render();
  }
  function createTask(form){
    const data=new FormData(form);const task={id:id(),objective:data.get('objective').trim(),targets:lines(data.get('targets')),permitted:lines(data.get('permitted')),excluded:lines(data.get('excluded')),authorization:data.get('authorization').trim(),preconditions:lines(data.get('preconditions')),acceptance:lines(data.get('acceptance')),actions:lines(data.get('actions')),risks:lines(data.get('risks')),rollback:data.get('rollback').trim(),rollbackAuthority:data.get('rollbackAuthority').trim(),rollbackVerification:data.get('rollbackVerification').trim(),stopConditions:lines(data.get('stopConditions')),createdAt:now(),status:'review',stage:0,approval:null};
    const missing=['targets','permitted','excluded','preconditions','acceptance','actions','risks','stopConditions'].filter(key=>!task[key].length);
    if(missing.length||!task.objective||!task.authorization||!task.rollback||!task.rollbackAuthority||!task.rollbackVerification){notify('Please complete every required task field.');return;}
    // Do not infer or manufacture authority; require a reference and keep its verification explicit.
    state.tasks.unshift(task);record('Task created',task,`Scope and authorization reference supplied: ${task.targets.join(', ')}. Authority not independently verified.`);form.reset();$('#task-dialog').close();render();openTask(task.id);notify('Task created. Validate it to begin the sequential workflow.');
  }
  function exportAudit(){
    const payload={exportedAt:now(),notice:'Local prototype export. Not tamper-proof, authenticated, or an authoritative audit record.',tasks:state.tasks,events:state.events};
    const blob=new Blob([JSON.stringify(payload,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=`axiomhive-audit-${new Date().toISOString().slice(0,10)}.json`;a.click();URL.revokeObjectURL(url);record('Audit export created',null,'Local JSON export downloaded; export integrity is not guaranteed.');render();notify('Local audit export downloaded.');
  }
  $('#task-form').addEventListener('submit',event=>{event.preventDefault();createTask(event.currentTarget);});
  $('#new-task-button').addEventListener('click',()=>$('#task-dialog').showModal());
  $$('[data-close]').forEach(button=>button.addEventListener('click',()=>button.closest('dialog').close()));
  $('#task-dialog').addEventListener('click',event=>{if(event.target===event.currentTarget)event.currentTarget.close();});
  $('#detail-dialog').addEventListener('click',event=>{if(event.target===event.currentTarget)event.currentTarget.close();});
  $('#task-search').addEventListener('input',renderTasks);
  $$('.filter').forEach(button=>button.addEventListener('click',()=>{$$('.filter').forEach(item=>item.classList.remove('active'));button.classList.add('active');activeFilter=button.dataset.filter;renderTasks();}));
  $('#export-button').addEventListener('click',exportAudit);
  $('#view-audit').addEventListener('click',()=>{renderAudit(25);$('#audit').scrollIntoView({behavior:'smooth',block:'center'});});
  $('#dismiss-notice').addEventListener('click',()=>{$('.notice').hidden=true;});
  $$('.nav-link').forEach(link=>link.addEventListener('click',()=>{$$('.nav-link').forEach(item=>item.classList.remove('active'));link.classList.add('active');}));
  render();
})();
