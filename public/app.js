const tip=document.querySelector('.chart-tooltip');
function resetTip(){if(tip)tip.hidden=true;}
document.addEventListener('pointerover',event=>{
  const point=event.target.closest?.('[data-tip]');
  if (!point || !tip) return;
  tip.textContent=point.dataset.tip;
  tip.hidden=false;
  tip.style.left=Math.min(window.innerWidth-tip.clientWidth-12,event.clientX+12)+'px';
  tip.style.top=Math.max(10,event.clientY-tip.clientHeight-14)+'px';
});
document.addEventListener('pointerout',event=>{if(event.target.closest?.('[data-tip]'))resetTip();});
document.querySelectorAll('select[name="range"]').forEach(select=>{
  const toggle=()=>select.form.querySelectorAll('.custom-time').forEach(field=>{
    field.hidden=select.value!=='custom';
    const input=field.querySelector('input');
    input.disabled=field.hidden;
  });
  select.addEventListener('change',toggle);
  toggle();
});
document.addEventListener('change',event=>{
  const select=event.target;
  if (!select.matches('[data-kind]')) return;
  for (const field of ['metric','subject','ap','band']) {
    if (select.form.elements[field]) select.form.elements[field].disabled=true;
  }
  select.form.requestSubmit();
});

function bindIncidentComparison() {
  const panel=document.querySelector('#baseline-comparison');
  const data=panel?.querySelector('[data-comparison-rows]');
  if (!data) return;
  const rows=JSON.parse(data.content.textContent);
  const form=panel.querySelector('[data-comparison-filters]');
  const timeline=document.querySelector('[data-incident-timeline]');
  const headers=[...panel.querySelectorAll('th')].map(cell=>{
    const link=cell.querySelector('a');
    return {cell,link,key:new URL(link.href).searchParams.get('sort')};
  });
  const body=panel.querySelector('tbody');
  const empty=panel.querySelector('[data-comparison-empty]');
  const count=panel.querySelector('[data-comparison-count]');
  const collator=new Intl.Collator('en-US',{numeric:true,sensitivity:'base'});
  const initial=new URL(location.href).searchParams;
  let sort=initial.get('sort'), dir=initial.get('dir')==='desc'?'desc':'asc';
  const compare=(a,b)=>{
    const missingA=a==null || a==='',missingB=b==null || b==='';
    if (missingA || missingB) return Number(missingA)-Number(missingB);
    const difference=typeof a==='number'?a-b:collator.compare(a,b);
    return dir==='asc'?difference:-difference;
  };
  const writeState=(params,state)=>{
    for (const [key,value] of Object.entries(state)) {
      if (value) params.set(key,value);
      else params.delete(key);
    }
  };
  const render=()=>{
    const comparisonBand=form.elements.comparisonBand.value;
    const comparisonMetric=form.elements.comparisonMetric.value;
    const index=headers.findIndex(header=>header.key===sort);
    const filtered=rows.filter(row=>(!comparisonBand || row.band===comparisonBand)
      && (!comparisonMetric || row.metric===comparisonMetric));
    if (index>=0) filtered.sort((a,b)=>compare(a.values[index],b.values[index])
      || (sort==='samples'?compare(a.baselineCount,b.baselineCount):0));
    const shown=filtered.slice(0,60);
    body.replaceChildren(...shown.map(row=>{
      const tr=document.createElement('tr');
      for (const text of row.cells) tr.insertCell().textContent=text;
      return tr;
    }));
    empty.hidden=filtered.length>0;
    count.textContent=`${shown.length} of ${filtered.length} comparisons`;
    const state={sort,dir:sort?dir:'',comparisonBand,comparisonMetric};
    for (const [key,value] of Object.entries(state)) timeline.elements[key].value=value ?? '';
    const url=new URL(location.href);
    writeState(url.searchParams,state);
    url.hash='baseline-comparison';
    history.replaceState(history.state,'',url);
    for (const {cell,link,key} of headers) {
      cell.querySelector('span[aria-hidden]')?.remove();
      cell.removeAttribute('aria-sort');
      if (key===sort) {
        cell.setAttribute('aria-sort',dir==='asc'?'ascending':'descending');
        const arrow=document.createElement('span');
        arrow.setAttribute('aria-hidden','true');
        arrow.textContent=dir==='asc'?' ▴':' ▾';
        cell.append(arrow);
      }
      const target=new URL(link.href);
      writeState(target.searchParams,{...state,sort:key,dir:key===sort && dir==='asc'?'desc':'asc'});
      link.href=target;
    }
  };
  for (const {link,key} of headers) link.addEventListener('click',event=>{
    if (event.button!==0 || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    dir=key===sort && dir==='asc'?'desc':'asc';
    sort=key;
    render();
  });
  form.addEventListener('submit',event=>{event.preventDefault();render();});
  form.addEventListener('change',render);
  form.querySelector('button').hidden=true;
}

async function loadIncident(container) {
  try {
    const response=await fetch(container.dataset.incidentAnalysis,{redirect:'error'});
    if (!response.ok) throw new Error('Incident analysis unavailable');
    container.innerHTML=await response.text();
    bindIncidentComparison();
    if (location.hash==='#baseline-comparison') document.querySelector(location.hash)?.scrollIntoView();
  } catch {
    const status=container.querySelector('[role="status"]');
    const fallback=container.querySelector('[data-incident-fallback]');
    if (status && fallback) {
      status.textContent='Could not load the incident analysis.';
      fallback.hidden=false;
    }
  } finally {
    container.removeAttribute('aria-busy');
  }
}
const incident=document.querySelector('[data-incident-analysis]');
if (incident) loadIncident(incident);
else bindIncidentComparison();

let timelineRequest;
document.addEventListener('submit',async event=>{
  const form=event.target;
  if (!form.matches('[data-incident-timeline]')) return;
  event.preventDefault();
  timelineRequest?.abort();
  const request=new AbortController();
  timelineRequest=request;
  const requested=new URL(form.action);
  requested.search=new URLSearchParams(new FormData(form));
  requested.searchParams.set('view','timeline');
  const status=form.querySelector('[data-timeline-status]');
  status.textContent='Updating timeline…';
  try {
    const response=await fetch(requested,{redirect:'error',signal:request.signal});
    if (!response.ok) throw new Error('Incident timeline unavailable');
    const markup=await response.text();
    if (request.signal.aborted) return;
    const template=document.createElement('template');
    template.innerHTML=markup;
    const replacement=template.content.querySelector('#incident-timeline');
    if (!replacement) throw new Error('Incident timeline missing');
    const oldPanel=form.closest('#incident-timeline');
    const regainFocus=oldPanel.contains(document.activeElement);
    const oldFocus=document.activeElement.name;
    const updated=replacement.querySelector('form');
    const current=new URL(location.href);
    const filters=document.querySelector('[data-comparison-filters]');
    for (const key of ['sort','dir','comparisonBand','comparisonMetric']) {
      updated.elements[key].value=current.searchParams.get(key) ?? '';
    }
    for (const key of ['kind','metric','subject']) {
      const value=requested.searchParams.get(key);
      if (value) current.searchParams.set(key,value);
      else current.searchParams.delete(key);
      if (filters) {
        filters.elements[key].value=value ?? '';
        for (const link of filters.parentElement.querySelectorAll('th a')) {
          const url=new URL(link.href);
          if (value) url.searchParams.set(key,value);
          else url.searchParams.delete(key);
          link.href=url;
        }
      }
    }
    history.replaceState(history.state,'',current);
    oldPanel.replaceWith(replacement);
    if (regainFocus) (updated.elements[oldFocus] || updated.querySelector('button')).focus();
  } catch {
    if (request.signal.aborted) return;
    status.textContent='Could not update the timeline. Apply the filters to try again.';
    for (const key of ['metric','subject']) form.elements[key].disabled=false;
  } finally {
    if (timelineRequest===request) timelineRequest=undefined;
  }
});

const settings=document.querySelector('[data-settings-dialog]');
if (settings) {
  settings.removeAttribute('open');
  settings.showModal();
  if (window.location.hash==='#optional-probes') settings.querySelector('#optional-probes')?.scrollIntoView({block:'start'});
  settings.addEventListener('cancel',event=>{
    event.preventDefault();
    window.location.assign('/');
  });
  const probes=settings.querySelector('[data-probes]');
  const template=settings.querySelector('[data-probe-template]');
  const add=settings.querySelector('[data-add-probe]');
  const empty=settings.querySelector('[data-probes-empty]');
  const update=()=>{
    add.disabled=probes.children.length>=40;
    empty.hidden=probes.children.length!==0;
  };
  add.addEventListener('click',()=>{
    const rows=[...probes.querySelectorAll('input[name$="_label"]')];
    const used=new Set(rows.map(row=>Number(row.name.split('_')[1])));
    let id=0;
    while(used.has(id)) id++;
    const fragment=template.content.cloneNode(true);
    for (const field of fragment.querySelectorAll('[name]')) field.name=field.name.replace('__INDEX__',String(id));
    probes.append(fragment);
    probes.lastElementChild.querySelector('input').focus();
    update();
  });
  probes.addEventListener('click',event=>{
    const button=event.target.closest('[data-remove-probe]');
    if (button) {
      button.closest('fieldset').remove();
      update();
      add.focus();
    }
  });
  update();
}
