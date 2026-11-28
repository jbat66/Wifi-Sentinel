const tip=document.querySelector('.chart-tooltip');
function resetTip(){tip.hidden=true;}
document.addEventListener('pointerover',event=>{
  const point=event.target.closest?.('[data-tip]');
  if (!point) return;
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
