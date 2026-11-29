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
document.querySelectorAll('[data-kind]').forEach(select=>select.addEventListener('change',()=>{
  for (const field of ['metric','subject','ap','band']) {
    if (select.form.elements[field]) select.form.elements[field].disabled=true;
  }
  select.form.requestSubmit();
}));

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
