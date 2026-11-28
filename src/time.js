export function stamp(ts,zone) {
  if (!Number.isFinite(ts)) return '—';
  return new Intl.DateTimeFormat('en-US',{
    timeZone:zone,month:'short',day:'numeric',hour:'numeric',minute:'2-digit',second:'2-digit',timeZoneName:'short',
  }).format(ts*1000);
}
export function timeField(ts,zone) {
  if (!Number.isFinite(ts)) return '';
  const parts=Object.fromEntries(new Intl.DateTimeFormat('en-CA',{
    timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',
    second:'2-digit',hourCycle:'h23',timeZoneName:'longOffset',
  }).formatToParts(ts*1000).map(part=>[part.type,part.value]));
  const offset=parts.timeZoneName.replace('GMT','') || '+00:00';
  return `${parts.year}-${parts.month}-${parts.day}T${parts.hour}:${parts.minute}:${parts.second}${offset}`;
}
export function readTime(value) {
  const m=/^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(Z|[+-]\d\d:\d\d)$/.exec(value ?? '');
  if (!m) return undefined;
  const [,year,month,day,hour,minute,second='00',offset]=m;
  const dt=new Date(`${year}-${month}-${day}T${hour}:${minute}:${second}${offset}`);
  const validation=new Date(`${year}-${month}-${day}T${hour}:${minute}:${second}Z`);
  if (!Number.isFinite(dt.getTime()) || validation.getUTCDate()!==Number(day) || Number(hour)>23) return undefined;
  return dt.getTime()/1000;
}
