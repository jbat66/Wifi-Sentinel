import { bands, epoch, metrics, severities, symptoms } from './metrics.js';
import { incidentAnalysis, incidentWindows, observationClient, observations } from './analysis.js';
import { formatDuration, readTime, stamp, timeField } from './time.js';
import { firewallReady, routerReady } from './connection.js';
import { lanAddress, macPattern } from './config.js';
import { dnsIdentity } from './dns.js';
import { clientAddress, pfCommands, pfIntervals, pfSudoReadCommands } from './pfsense.js';
import { clientLease, isDhcpEvent } from './dhcp.js';
import { clientManufacturer } from './mac-vendor.js';
import { probeMonitored } from './probes.js';

export const escape = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
const h=escape;
export const fmt=(value,unit='',places=1)=>Number.isFinite(value)
  ? `${Number(value.toFixed(places)).toLocaleString('en-US')}${unit==='%'?'%':unit?' '+unit:''}` : '—';
const symbol = (name) => {
  const paths={
    overview:'M3 10h7V3H3zm11 11h7v-8h-7zm-11 0h7v-7H3zm11-18v6h7V3z',
    history:'M3 3v18h18M7 15l4-5 4 3 5-7',
    clients:'M4 4h16v11H4zm4 16h8m-4-5v5',
    probes:'M3 12h4l3-7 4 14 3-7h4',
    firewall:'M12 3 3.7 6.5v5.8c0 4.5 3.3 7.4 8.3 9.2 5-1.8 8.3-4.7 8.3-9.2V6.5L12 3zm-3 9 2 2 4-4',
    incidents:'M12 3 2 20h20zm0 6v5m0 3v.1',
    storage:'M3 6c0-2 4-3 9-3s9 1 9 3-4 3-9 3-9-1-9-3v12c0 2 4 3 9 3s9-1 9-3V6M3 12c0 2 4 3 9 3s9-1 9-3',
    report:'M12 5v14M5 12h14',
    gear:'M12 8.8a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 0-6.4zM10.4 2h3.2l.7 2.7 2 .9 2.5-1.4 2.2 2.2-1.4 2.5.9 2 2.7.7v3.2l-2.7.7-.9 2 1.4 2.5-2.2 2.2-2.5-1.4-2 .9-.7 2.7h-3.2l-.7-2.7-2-.9-2.5 1.4L3 20l1.4-2.5-.9-2-2.7-.7v-3.2l2.7-.7.9-2L3 6.4l2.2-2.2 2.5 1.4 2-.9z',
  };
  return `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
};
const section=(heading,content,extra='',id='')=>`<section class="panel ${extra}"${id?` id="${h(id)}" tabindex="-1"`:''}><h2>${h(heading)}</h2>${content}</section>`;
const pill=(text,tone='')=>`<span class="pill ${tone}">${h(text)}</span>`;
const token=ctx=>`<input type="hidden" name="csrf" value="${h(ctx.csrf)}">`;
const report=ctx=>`<form method="post" action="/incidents/report">${token(ctx)}<button class="primary" type="submit">${symbol('report')}Report Network Problem</button></form>`;
const option=(val,caption,active)=>`<option value="${h(val)}"${val===active?' selected':''}>${h(caption)}</option>`;
const checkbox = (name,value,caption,yes)=>`<label class="choice"><input type="checkbox" name="${h(name)}" value="${h(value)}"${yes?' checked':''}>${h(caption)}</label>`;
const link=(href,caption,style='')=>`<a${style?` class="${style}"`:''} href="${h(href)}">${h(caption)}</a>`;
const empty=(message='Waiting for data.')=>`<p class="empty">${h(message)}</p>`;
const top=(title,description,action='')=>`<header class="page-head"><div><h1>${h(title)}</h1><p>${h(description)}</p></div>${action}</header>`;
const query=(path,params)=>`${path}?${new URLSearchParams(Object.entries(params).filter(([,value])=>value!=='' && value!==undefined && value!==null))}`;
const probeHistoryFilters=params=>Object.fromEntries(['metric','range','from','to','end','ap','band'].map(key=>[key,params.get(key)]));
const probeEditUrl=(subject,params)=>query('/probes/edit',{subject,...probeHistoryFilters(params)});
const probeDeleteUrl=(subject,params)=>query('/probes/delete',{subject,...(params?probeHistoryFilters(params):{})});
export const probeHistoryUrl=(subject,params,saved)=>query('/history',
  {kind:'probe',subject,...probeHistoryFilters(params),saved:saved?'yes':undefined});
const detailUrl=mac=>`/clients/${encodeURIComponent(mac)}`;
const incidentUrl=id=>`/incidents/${id}`;
const tierInfo = 'Missing measurements appear as gaps.';
const sourceLabel=kind=>({firewall:'pfSense system',firewallVitals:'pfSense resources',firewallInterface:'pfSense traffic',
  firewallLink:'pfSense link state',firewallDisk:'pfSense disk',gateway:'pfSense gateways'})[kind]
  ?? kind[0].toUpperCase()+kind.slice(1);
const dhcpSourceLabels={leases:'DHCP leases',reservations:'DHCP reservations'};
const pfLabel=source=>dhcpSourceLabels[source.slice(3)] ?? pfCommands[source.slice(3)]?.[1] ?? 'SSH connection';
const gatewayEvent=event=>['gateway-alarm','gateway-recovery'].includes(event.type);
const freshness = (source,ctx,now=epoch()) => {
  const row=ctx.store.collection().find(r=>r.source===source);
  const pfSource=source.slice(3);
  const interval=source.startsWith('pf:')?pfIntervals[dhcpSourceLabels[pfSource]?'dhcp':pfCommands[pfSource]?.[0]]:ctx.config.intervals[source];
  const limit=Math.max(90,(interval ?? 30000)*2.2/1000);
  return {row, ok:!!row?.succeeded && now-row.succeeded<=limit && !row.error};
};
const freshAge=(ctx,key,min=90)=>Math.max(min,(ctx.config.intervals[key] ??
  (['firewallVitals','firewallLink','firewallDisk'].includes(key)?pfIntervals.detail:30000))*2.2/1000);
const apNames=store=>new Map(['radio','client','mesh'].flatMap(k=>store.recent(k).map(row=>[row.ap,row.meta.apName || row.ap])).filter(([key])=>key));
function statusText(ctx) {
  if (ctx.config.mode==='demo') return {label:'Simulation',tone:'warn'};
  if (!routerReady(ctx.config)) return {label:'Setup needed',tone:'warn'};
  const statuses=ctx.store.collection();
  if (!statuses.length) return {label:'Starting collection',tone:'neutral'};
  const relevant=['radio','client','system','mesh','log'];
  return relevant.every(key=>freshness(key,ctx).ok)
    ? {label:'Collecting live',tone:'good'} : {label:'Collection degraded',tone:'warn'};
}
function documentHead(title) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${h(title)} · WiFi Sentinel</title>
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48 256x256">
<link rel="icon" type="image/png" sizes="32x32" href="/favicon.png">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="icon" type="image/png" sizes="512x512" href="/icon-512.png">
<link rel="apple-touch-icon" sizes="192x192" href="/icon-192.png">
<link rel="stylesheet" href="/app.css"><script src="/app.js" defer></script></head>`;
}
export function layout(ctx,title,tab,content) {
  const status=statusText(ctx);
  const nav=[['overview','Overview','/'],['history','History','/history'],['clients','Clients','/clients'],
    ['probes','Probes','/probes'],['incidents','Incidents','/incidents'],['storage','Storage','/storage']];
  if (ctx.config.firewall.host) nav.splice(4,0,['firewall','pfSense','/pfsense']);
  return `${documentHead(title)}
<body><aside class="rail"><a href="/" class="brand"><img src="/icon-192.png" alt="" width="37" height="37"><strong>WiFi Sentinel</strong></a>
<nav aria-label="Main navigation">${nav.map(([key,name,path])=>`<a href="${path}"${tab===key?' aria-current="page"':''}>${symbol(key)}${h(name)}</a>`).join('')}</nav>
<div class="rail-foot"><a href="/settings" class="settings-link"${tab==='settings'?' aria-current="page"':''}>${symbol('gear')}Settings</a>
<div class="rail-status">${pill(status.label,status.tone)}<span>${h(ctx.config.zone.replaceAll('_',' '))}</span><span>${h(ctx.version)}</span></div>
<form action="/logout" method="post">${token(ctx)}<button class="rail-sign-out" type="submit">Sign out</button></form></div></aside>
<main class="main">${content}<footer>WiFi Sentinel <span>${h(status.label)}</span></footer></main>
<div class="chart-tooltip" hidden role="status"></div></body></html>`;
}
export function authPage(ctx,setup,error='',username='',created=false) {
  const title=setup?'Create administrator':'Sign in';
  return `${documentHead(title)}
<body class="account-page"><main class="account-card">
<div class="account-brand"><img src="/icon-192.png" alt="" width="48" height="48"><strong>WiFi Sentinel</strong></div>
<h1>${title}</h1><p class="muted">${setup?'Create this server’s administrator account to get started.':'Sign in to view your network and incidents.'}</p>
${created&&!setup?'<p class="notice" role="status">Administrator created. Sign in to configure your router.</p>':''}
${error?`<p class="form-message" role="alert">${h(error)}</p>`:''}
<form class="stack" action="${setup?'/setup':'/login'}" method="post">${token(ctx)}
<label>Username<input name="username" autocomplete="username" value="${h(username)}" maxlength="64" required autofocus></label>
<label>Password<input type="password" name="password" autocomplete="${setup?'new-password':'current-password'}" ${setup?'minlength="12" ':''}maxlength="256" required></label>
${setup?'<label>Confirm password<input type="password" name="confirm" autocomplete="new-password" minlength="12" maxlength="256" required></label><p class="muted">Use at least 12 characters.</p>':''}
<button class="primary">${title}</button></form>
<div class="account-version">${h(ctx.version)}</div></main></body></html>`;
}
function probeDraft(fields,index) {
  return Object.fromEntries(['label','host','method','group','port','path','mac','enabled'].map(key=>[
    key,key==='enabled'?fields.get(`probe_${index}_${key}`)==='1':fields.get(`probe_${index}_${key}`),
  ]));
}
function probeFields(index,probe={},result,mode='settings') {
  const name=key=>`probe_${index}_${key}`;
  const input=(key,label,attrs='')=>`<label>${label}<input name="${name(key)}" value="${h(probe[key])}" ${attrs}></label>`;
  const required=mode==='settings'?'':' required';
  return `<fieldset class="probe-row"><legend>${h(probe.label || 'Probe')}</legend>
${result?`<p class="probe-result">${pill(result.status,result.tone)} <span>${h(result.detail)}</span></p>`:''}
<div class="settings-fields">${input('label','Label',`maxlength="60"${required}`)}${input('host','IP address',`placeholder="192.168.1.10" maxlength="15"${required}`)}
<label>Method<select name="${name('method')}">${['icmp','tcp','http','https','rtsp'].map(m=>option(m,m.toUpperCase(),probe.method ?? 'icmp')).join('')}</select></label>
<label>Connection<select name="${name('group')}">${['other','wired','wireless'].map(g=>option(g,g[0].toUpperCase()+g.slice(1),probe.group ?? 'other')).join('')}</select></label>
${input('port','Port','type="number" min="1" max="65535" placeholder="Default for method"')}
${input('path','HTTP or RTSP path','maxlength="300" placeholder="/"')}
${mode==='client'?input('mac','Linked device MAC','readonly'):input('mac','Device MAC (optional)','maxlength="17"')}</div>
<div class="probe-actions">${checkbox(name('enabled'),'1','Enabled',probe.enabled!==false)}
${mode==='settings'?'<button type="button" data-remove-probe>Remove probe</button>':''}</div></fieldset>`;
}
export function settingsPage(ctx,error='',saved=false,fields) {
  const router=ctx.config.router;
  const field=(key,value)=>h(fields?.get(key) ?? value);
  const configured=routerReady(ctx.config);
  let probes=ctx.config.probes;
  const results=probeResults(ctx);
  if (fields) {
    const indexes=[...new Set([...fields.keys()].map(k=>/^probe_(\d{1,3})_label$/.exec(k)?.[1]).filter(Boolean))].slice(0,40);
    probes=indexes.map(index=>probeDraft(fields,index));
  }
  return layout(ctx,'Settings','settings',`<dialog open class="settings-dialog" aria-labelledby="settings-title" data-settings-dialog>
<header class="dialog-head"><div><h1 id="settings-title">Settings</h1><p class="muted">Configure router access and optional device probes.</p></div>
<a href="/" class="button" aria-label="Close settings">Close</a></header>
${saved?'<p class="notice" role="status">Settings saved.</p>':''}
${error?`<p class="form-message" role="alert">${h(error)} Private key fields are cleared after a submission.</p>`:''}
<form class="stack settings-form" method="post" action="/settings">${token(ctx)}
<section><h2>Router</h2><div class="settings-fields">
<label>Host<input name="host" placeholder="192.168.1.1" value="${field('host',router.host)}" maxlength="253"></label>
<label>SSH port<input name="port" type="number" min="1" max="65535" value="${field('port',router.port)}"></label>
<label>Device name<input name="routerName" value="${field('routerName',router.name)}" maxlength="120"></label>
<label>SSH username<input name="routerUser" value="${field('routerUser',router.user)}" maxlength="120" autocomplete="off"></label>
<label>LAN DNS server (optional)<input name="dnsServer" value="${field('dnsServer',ctx.config.dnsServer)}" maxlength="15" placeholder="System DNS server"></label></div>
<p class="muted">Use your LAN DNS server to look up client hostnames. Leave blank to use the container’s system DNS.</p>
<div class="stack key-fields"><label>SSH private key<textarea name="routerKey" maxlength="20000" autocomplete="off" spellcheck="false" placeholder="${configured?'Leave blank to keep the saved key':'-----BEGIN OPENSSH PRIVATE KEY-----'}"></textarea></label>
<label>Verified SSH host key<textarea name="hostKey" maxlength="12000" autocomplete="off" spellcheck="false" placeholder="${configured?'Leave blank to keep the saved host key':'ssh-ed25519 AAAA…'}"></textarea></label></div>
<p class="muted">Use an unencrypted OpenSSH private key. For the verified host key, paste the router’s public SSH host key or its trusted <code>known_hosts</code> entry.</p></section>
<section><h2>pfSense firewall</h2>${link('/settings/pfsense','Configure pfSense','button')}</section>
<section id="optional-probes"><div class="section-line"><h2>Optional probes</h2><button type="button" data-add-probe>Add probe</button></div>
<p class="muted">Probe private IPv4 addresses. ICMP needs no port. TCP needs a port. HTTP(S) and RTSP can use their default ports.</p>
<p class="muted" data-probes-empty${probes.length?' hidden':''}>No probes configured.</p>
<div data-probes class="stack">${probes.map((r,i)=>probeFields(i,r,fields?undefined:results.get(r.label))).join('')}</div>
<template data-probe-template>${probeFields('__INDEX__')}</template></section>
<div class="dialog-actions"><button class="primary">Save settings</button></div></form>
</dialog>`);
}
function firewallCheckResults(result) {
  if (!result) return '';
  if (result.error) return `<p class="form-message" role="alert">${h(result.error)}</p>`;
  return table(['Check','Result'],result.checks.map(([label,error,detail])=>[
    h(label),`${error?pill('Degraded','warn'):pill('Succeeded','good')}
    ${error||detail?`<span class="cell-sub">${h(error||detail)}</span>`:''}`,
  ]));
}
export function firewallSettingsPage(ctx,{saved,error,fields,test}={}) {
  const f=ctx.config.firewall;
  const field=key=>h(fields?.get(key) ?? f[key]);
  const configured=firewallReady(ctx.config);
  return layout(ctx,'pfSense settings','settings',`${top('pfSense settings','Configure the firewall’s read-only SSH connection.',
    link('/settings','Back to settings','button'))}
${section('Firewall connection',`${error?`<p class="form-message" role="alert">${h(error)}</p>`:''}
${saved?'<p class="notice" role="status">pfSense settings saved.</p>':''}
<form class="stack" method="post" action="/settings/pfsense">${token(ctx)}
<div class="settings-fields">
<label>Host<input name="host" value="${field('host')}" placeholder="10.0.0.1" maxlength="15"></label>
<label>SSH port<input name="port" type="number" min="1" max="65535" value="${field('port')}"></label>
<label>SSH username<input name="user" value="${field('user')}" maxlength="120"></label>
<label>Device name<input name="name" value="${field('name')}" maxlength="120"></label></div>
<label>SSH private key<textarea name="privateKey" maxlength="20000" autocomplete="off" spellcheck="false"
  placeholder="${configured?'Leave blank to keep the saved key':'-----BEGIN OPENSSH PRIVATE KEY-----'}"></textarea></label>
<label>Verified SSH host key<textarea name="hostKey" maxlength="12000" autocomplete="off" spellcheck="false"
  placeholder="${configured?'Leave blank to keep the saved host key':'ssh-ed25519 AAAA…'}"></textarea></label>
 ${checkbox('sudoReads','1','Use sudo for restricted log and Kea lease reads',fields?fields.get('sudoReads')==='1':f.sudoReads)}
<details><summary>Exact pfSense sudo rules</summary><p class="muted">On pfSense, use your SSH username, run as root, and check No Password.
  Paste the exact commands for the checks you want to enable.</p>
<pre>${h(pfSudoReadCommands.join('\n'))}</pre></details>
<p class="muted">Use an unencrypted OpenSSH private key. Clear the host to disable pfSense collection.</p>
<button class="primary">Save pfSense settings</button></form>`)}
${configured?section('Test connection',`<form action="/pfsense/test" method="post" class="action-row">${token(ctx)}
  <button>Test saved connection</button>${link('/pfsense','View pfSense','button')}</form>${firewallCheckResults(test)}`):''}`);
}
export function firewallPage(ctx,{capture}={}) {
  const firewall=ctx.config.firewall;
  const now=epoch();
  const rows=kind=>ctx.store.recent(kind).filter(row=>row.ap===firewall.host);
  const history=(kind,metric,subject,label)=>link(query('/history',{kind,metric,subject,ap:firewall.host}),label,'text-link');
  const syst=Object.assign({},...['firewall','firewallVitals'].flatMap(kind=>rows(kind))
    .filter(row=>now-row.ts<450).map(row=>row.values));
  const useAcpi=syst.temperature===undefined && syst.acpiTemperature!==undefined;
  const disks=rows('firewallDisk').filter(row=>row.values.used>=1);
  const links=new Map(rows('firewallLink').filter(row=>now-row.ts<450).map(row=>[row.subject,row.values.up]));
  const status=ctx.store.collection().filter(row=>row.source.startsWith('pf:'));
  const diagnosticForm=firewallReady(ctx.config)&&ctx.config.mode==='live'&&ctx.config.rawLimit
    ?`<form action="/pfsense/capture" method="post">${token(ctx)}<button>Capture diagnostics</button></form>`:'';
  return layout(ctx,firewall.name,'firewall',`${top(firewall.name,firewall.host || 'Configure a firewall to start collection.',
    `<div class="action-row">${link('/settings/pfsense','pfSense settings','button')}${diagnosticForm}</div>`)}
${capture?section('Diagnostic capture',`${capture.stored?'<p class="notice" role="status">Capture saved under Storage.</p>':''}
 ${capture.stored?link('/storage','Open Storage','button'):''}${firewallCheckResults(capture)}`):''}
<div class="stats">${stat('CPU load (1m)',fmt(syst.load1,'',2),`5m ${fmt(syst.load5,'',2)} · 15m ${fmt(syst.load15,'',2)}`)}
${useAcpi?stat('ACPI temperature',fmt(syst.acpiTemperature,'°C'),'Hottest thermal zone'):
  stat('CPU temperature',fmt(syst.temperature,'°C'),'Hottest core')}
${stat('PF states',fmt(syst.states),'Active entries')}
${stat('Free memory',fmt(syst.memFree,'MiB'),'Latest sample')}</div>
<div class="dashboard-grid">
${section('System measurements',`<div class="action-row">${[['firewall','load1','CPU load'],['firewall','uptime','Uptime'],
 ['firewallVitals','cpu','CPU usage'],['firewallVitals',useAcpi?'acpiTemperature':'temperature','Temperature'],['firewallVitals','memFree','Memory'],
 ['firewall','states','Firewall states'],['firewallVitals','mbufsInUse','Network buffers']]
 .map(([kind,metric,label])=>history(kind,metric,firewall.host,label)).join(' ')}</div>`)}
${section('Gateways',rows('gateway').length?table(['Gateway','Round-trip time','Variation','Loss','Last read'],
 rows('gateway').map(row=>[history('gateway','latency',row.subject,row.subject),h(fmt(row.values.latency,'ms')),
  h(fmt(row.values.variation,'ms')),history('gateway','loss',row.subject,fmt(row.values.loss,'%')),
  h(stamp(row.ts,ctx.config.zone))])):empty('Waiting for gateway measurements.'))}
${section('Interface traffic and errors',rows('firewallInterface').length?table(['Interface','Carrier','TX','RX','TX errors','RX errors','TX drops','RX drops'],
 rows('firewallInterface').map(row=>[h(row.subject),h(links.has(row.subject)?links.get(row.subject)?'Active':'No carrier':'—'),
  ...[['txMbps','Mbps'],['rxMbps','Mbps'],['txError','/s'],['rxError','/s'],['txDrop','/s'],['rxDrop','/s']]
    .map(([metric,unit])=>history('firewallInterface',metric,row.subject,fmt(row.values[metric],unit))) ])):empty(),'span-two')}
${section('Disk usage',disks.length?table(['Mount','Used'],disks.map(row=>[
  history('firewallDisk','used',row.subject,row.subject),h(fmt(row.values.used,'%'))])):empty('No mounts reporting at least 1% usage.'))}
${section('Gateway alarms and recoveries',showEvents(ctx,ctx.store.eventList(now-86400,now,500)
  .filter(event=>gatewayEvent(event)&&event.ap===firewall.host).slice(0,20)))}
${section('Data collection',status.length?table(['Check','Last successful','Status'],status.map(row=>[
  h(pfLabel(row.source)),h(stamp(row.succeeded,ctx.config.zone)),row.error?
    `${pill('Degraded','warn')}<span class="cell-sub">${h(row.error)}</span>`:
    freshness(row.source,ctx,now).ok?pill('Current','good'):pill('Stale','neutral'),
])):empty(),'span-two')}</div>`);
}
function table(headers,rows,attribute='') {
  return `<div class="table-scroll"><table ${attribute}><thead><tr>${headers.map(c=>typeof c==='string'?`<th scope="col">${h(c)}</th>`:
    `<th scope="col"${c.direction?` aria-sort="${c.direction==='asc'?'ascending':'descending'}"`:''}>${link(c.href,c.label,'sort-link')}${c.direction?` <span aria-hidden="true">${c.direction==='asc'?'▴':'▾'}</span>`:''}</th>`).join('')}</tr></thead>
<tbody>${rows.map(row=>`<tr>${row.map(c=>`<td>${c ?? '—'}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function stat(label,value,caption,style='',href='') {
  return `<div class="stat ${style}"><span class="stat-label">${h(label)}</span><strong>${href?link(href,value):h(value)}</strong><span class="stat-foot">${h(caption)}</span></div>`;
}
const palette=['#087d69','#5167bd','#b75934','#147f9c','#873d7b','#667d25','#9a7018','#647084'];
const seriesKey = row => `${row.subject}|${row.ap}|${row.band}`;
function chart(ctx,{rows,from,to,unit='',title,markers=[],summary='',gap=50,min,max,duration=false,signalDirection=false,showRange=false}) {
  if (!rows.length && !markers.length) return `<div class="chart-empty">${empty('No measurements in this time range.')}</div>`;
  let lowest=Infinity,highest=-Infinity;
  for (const row of rows) {
    lowest=Math.min(lowest,showRange?row.lo ?? row.y:row.y);
    highest=Math.max(highest,showRange?row.hi ?? row.y:row.y);
  }
  const floor=min ?? (rows.length?lowest:0);
  const ceiling=max ?? (rows.length?highest:1);
  const pad=floor===ceiling?Math.max(Math.abs(floor)*.08,1):Math.max((ceiling-floor)*.08,.06);
  const lo=min ?? (duration?Math.max(0,floor-pad):floor-pad), hi=max ?? ceiling+pad;
  const formatValue=(value,places)=>duration?formatDuration(value):fmt(value,unit,places);
  const tickValues=Array.from({length:5},(_,i)=>lo+(hi-lo)*i/4);
  const tickLabels=tickValues.map(value=>formatValue(value,1));
  const left=Math.max(63,Math.max(...tickLabels.map(label=>label.length))*10+16);
  const right=signalDirection?824:876;
  const [topY,width,height]=[15,right-left,175];
  const x=ts=>left+(Math.min(to,Math.max(from,ts))-from)/(to-from||1)*width;
  const y=v=>topY+height-(Math.min(hi,Math.max(lo,v))-lo)/(hi-lo||1)*height;
  const timeFormat=new Intl.DateTimeFormat('en-US',to-from>86400?{
    timeZone:ctx.config.zone,month:'short',day:'numeric',...(to-from<345600?{hour:'numeric'}:{}),
  }:{timeZone:ctx.config.zone,hour:'numeric',minute:'2-digit'});
  const sets=[...Map.groupBy(rows,seriesKey).entries()].slice(0,8);
  const names=apNames(ctx.store);
  const ids=ctx.store.devices();
  const label=row=>{
    if (row.label) return row.label;
    const ap=ctx.config.apNames.get(row.ap) || names.get(row.ap) || row.ap;
    const name=ids.get(row.subject)?.name;
    if (macPattern.test(row.subject)) return [name || row.subject,ap,row.band].filter(Boolean).join(' · ');
    if (name) return name;
    if (row.band && row.subject.startsWith('wl')) return `${ap} · ${row.band}`;
    return row.band && ap?`${row.subject} · ${ap} ${row.band}`:row.subject;
  };
  const ticks=tickValues.map((v,i)=>{
    const py=y(v);
    const t=from+(to-from)*i/4, px=x(t);
    return `<line x1="${left}" y1="${py}" x2="${left+width}" y2="${py}" class="gridline"/>
      <text x="${left-9}" y="${py+4}" text-anchor="end">${h(tickLabels[i])}</text>
      <text x="${px}" y="216" text-anchor="${i===0?'start':i===4?'end':'middle'}">${h(timeFormat.format(t*1000))}</text>`;
  }).join('');
  const brands=sets.map(([,data],i)=>{
    const segments=[[]];
    const thisGap=Math.max(gap,(to-from)/180);
    let previous;
    for (const item of data) {
      if (previous && item.x-previous.x>thisGap) segments.push([]);
      segments.at(-1).push(item);
      previous=item;
    }
    const color=palette[i];
    const plots=segments.map(group=>{
      const d=group.map((p,index)=>`${index?'L':'M'}${x(p.x).toFixed(1)},${y(p.y).toFixed(1)}`).join(' ');
      return group.length===1?`<circle cx="${x(group[0].x)}" cy="${y(group[0].y)}" r="3" fill="${color}"/>`
        :`<path d="${d}" fill="none" stroke="${color}" stroke-width="2.4" vector-effect="non-scaling-stroke"/>`;
    }).join('');
    const ranges=[];
    const points=data.map(p=>{
      const px=x(p.x).toFixed(1);
      const hasRange=showRange && Number.isFinite(p.lo) && Number.isFinite(p.hi) && p.hi>p.lo;
      const value=formatValue(p.y,2);
      const details=hasRange?`Avg ${value} · Low ${formatValue(p.lo,2)} · High ${formatValue(p.hi,2)}`:value;
      const timestamp=stamp(p.x,ctx.config.zone);
      const tip=h(`${label(p)} · ${hasRange?'Bucket starting ':''}${timestamp} · ${details}`);
      if (hasRange) {
        const high=y(p.hi).toFixed(1),low=y(p.lo).toFixed(1);
        ranges.push(`<line class="chart-range" x1="${px}" x2="${px}" y1="${high}" y2="${low}" stroke="${color}"
          vector-effect="non-scaling-stroke" data-tip="${tip}"><title>${h(details)}</title></line>`);
      }
      return `<circle class="chart-point" cx="${px}" cy="${y(p.y).toFixed(1)}" r="5"
        data-tip="${tip}"><title>${h(details)}</title></circle>`;
    }).join('');
    return {plots,points,ranges:ranges.join(''),name:label(data[0])};
  });
  const relevant=markers.filter(m=>m.start<=to && (m.end ?? to)>=from).slice(0,24);
  const shade=relevant.map(m=>{
    const start=x(m.start), end=x(m.end ?? to);
    return `<rect fill="#edb293" opacity=".21" x="${start}" y="${topY}" width="${Math.max(2,end-start)}" height="${height}"/>`;
  }).join('');
  const marks=relevant.map(m=>{
    const pos=x(m.start);
    return `<a class="chart-marker" href="${incidentUrl(m.id)}" aria-label="Open incident ${m.id}"><title>${h(m.description || `Incident ${m.id}`)}</title>
      <line x1="${pos}" y1="${topY}" x2="${pos}" y2="${topY+height}" stroke="#b75031" stroke-dasharray="5 5"/>
      <rect x="${pos-7}" y="${showRange?1:topY}" width="14" height="${showRange?10:16}" rx="3" fill="#b75031"/></a>`;
  }).join('');
  const direction=signalDirection?`<text x="${right+10}" y="${topY+4}">Better</text>
    <text x="${right+10}" y="${topY+height+4}">Worse</text>`:'';
  const accessibleTitle=signalDirection?`${title}. Better signal at the top, worse signal at the bottom.`:title;
  const hasRanges=brands.some(brand=>brand.ranges);
  return `<figure class="chart"><div class="chart-body"><svg viewBox="0 0 894 228" role="img" aria-label="${h(accessibleTitle)}">
    ${ticks}${direction}${shade}${brands.map(b=>b.ranges).join('')}${brands.map(b=>b.plots).join('')}${brands.map(b=>b.points).join('')}${marks}</svg></div>
    <figcaption>${brands.map((b,i)=>`<span><i class="swatch swatch-${i}"></i>${h(b.name)}</span>`).join('')}
    ${relevant.length?'<span><i class="swatch incident-swatch"></i>Incident</span>':''}</figcaption>
    ${summary || hasRanges?`<p class="muted chart-note">${hasRanges?'The line shows the average. Vertical marks show the recorded low and high for each time bucket. ':''}${h(summary)}</p>`:''}</figure>`;
}
function getSeries(ctx,kind,key,from,to,filters={},raw=false) {
  return ctx.store.series(kind,key,from,to,filters,ctx.config.retention,raw);
}
const durationRanges={'15m':900,'1h':3600,'6h':21600,'24h':86400,'7d':604800,'30d':2592000,'90d':7776000,'1y':31536000};
export function timeRange(ctx,params,defaultRange='1h') {
  const range=params.get('range') ?? defaultRange;
  const now=epoch();
  if (range==='custom') {
    const from=readTime(params.get('from')),to=readTime(params.get('to'));
    if (!(to>from) || to-from>366*86400 || to>now+86400) return {range:'1h',from:now-3600,to:now,error:'Enter an ordered range of up to 366 days with numeric offsets.'};
    return {range,from,to};
  }
  const choice=Object.hasOwn(durationRanges,range)?range:defaultRange;
  const requestedEnd=params.get('end');
  const anchor=/^[1-9]\d{0,9}$/.test(requestedEnd ?? '') && Number(requestedEnd)<=now &&
    (!params.has('anchorRange') || params.get('anchorRange')===choice)?Number(requestedEnd):undefined;
  const to=anchor ?? now;
  return {range:choice,from:to-durationRanges[choice],to,anchor};
}
const rangeLabels={'15m':'Last 15 minutes','1h':'Last hour','6h':'Last 6 hours','24h':'Last 24 hours','7d':'Last 7 days',
  '30d':'Last 30 days','90d':'Last 90 days','1y':'Last year',custom:'Custom time range'};
const rangeInputs=(ctx,range)=>`<label>Time range<select name="range">${Object.entries(rangeLabels).map(([id,l])=>option(id,l,range.range)).join('')}</select></label>
  ${range.anchor?`<input type="hidden" name="end" value="${range.anchor}"><input type="hidden" name="anchorRange" value="${h(range.range)}">`:''}
  <label class="custom-time">From <input name="from" value="${h(timeField(range.from,ctx.config.zone))}" maxlength="28"></label>
  <label class="custom-time">To <input name="to" value="${h(timeField(range.to,ctx.config.zone))}" maxlength="28"></label>`;
function observationCards(ctx,list,management) {
  return list.length?`<div class="observations">${list.map(o=>{
    const mac=observationClient(o);
    const ignoredClient=management?.ignoredClients.has(mac);
    const ignored=ignoredClient || management?.ignored.has(o.id);
    return `<article class="observation">
    <div class="eyebrow">${h([o.level,o.confidence,ignored?'Ignored':''].filter(Boolean).join(' · '))}</div>
    ${Number.isFinite(o.ts)?`<time class="observation-time" datetime="${new Date(o.ts*1000).toISOString()}">${h(stamp(o.ts,ctx.config.zone))}</time>`:''}
    <h3>${mac?link(detailUrl(mac),o.title):h(o.title)}</h3>
    <p>${h(o.evidence)}</p>${o.action?`<p class="recommendation">${h(o.action)}</p>`:''}
    ${management?`<form method="post" action="/observations/visibility">${token(ctx)}
      ${ignoredClient?`<input type="hidden" name="client" value="${h(mac)}">`:`<input type="hidden" name="observation" value="${h(o.id)}">`}
      ${management.showIgnored?'<input type="hidden" name="show" value="ignored">':''}
      <button name="action" value="${ignored?'restore':'ignore'}">${ignored?'Restore':'Ignore'}</button></form>`:''}
    </article>`;
  }).join('')}</div>`
    :empty('No sustained conditions crossed the configured thresholds in this window.');
}
function showEvents(ctx,events) {
  return events.length?table(['Time','Event','Details'],events.map(e=>[
    h(stamp(e.ts,ctx.config.zone)),h(e.type.replaceAll('-',' ')),h(e.detail),
  ])):empty('No matching events in this time range.');
}
function incidentsList(ctx,rows,compact=false) {
  return rows.length?`<div class="feed">${rows.slice(0,compact?6:100).map(r=>`<a href="${incidentUrl(r.id)}" class="feed-row">
    <div><strong>${h(r.description || 'Network problem')}</strong>
    <span>${h(stamp(r.start,ctx.config.zone))} · ${h(r.band)}${r.severity!=='Unspecified'?` · ${h(r.severity)}`:''}</span></div>
    ${pill(r.end===null?'Open':'Resolved',r.end===null?'warn':'good')}</a>`).join('')}</div>`:empty('No incidents reported.');
}
const radioLatest=(ctx,band)=>ctx.store.recent('radio',epoch()-freshAge(ctx,'radio')).filter(r=>r.band===band);
const wifiBands=['2.4 GHz','5 GHz'];
const recentlyObserved=(ctx,row,now)=>now-(row.meta.lastSeen ?? row.ts)<=freshAge(ctx,'client',210);
function radioTile(ctx,band,list,notes,clientCount) {
  const newest=(name)=>list.find(r=>Number.isFinite(r.values[name]))?.values[name];
  const latestBusy=ctx.store.raw(epoch()-freshAge(ctx,'radio'),epoch(),'radio',band==='2.4 GHz'?'wl0':'wl1',100)
    .findLast(r=>Number.isFinite(r.values.busy));
  const busy=latestBusy?.values.busy;
  const busyStyle=busy>90?' radio-busy-high':busy>75?' radio-busy-elevated':'';
  const down=newest('up')===0;
  const busyProblem=notes.some(n=>n.key==='busy' && n.subject===(band==='2.4 GHz'?'wl0':'wl1'));
  const label=busy===undefined?'Awaiting sample':down?'Radio down':busyProblem?'Sustained load':busy>=ctx.config.thresholds.busy?'High at last sample':'Normal range';
  const router=latestBusy?.values ?? {};
  return `<article class="radio-tile${busyStyle}"><div class="metric-head"><h3>${h(band)}</h3>${pill(label,busy===undefined?'neutral':down||busyProblem?'warn':'good')}</div>
    <div class="radio-value">${h(fmt(busy,'%'))}</div><span class="muted">Channel busy</span>
    <meter class="meter" aria-label="Channel busy" min="0" max="100" value="${Number.isFinite(busy)?Math.max(0,Math.min(busy,100)):0}"></meter>
    <div class="radio-meta"><span>Ch ${h(fmt(router.channel))} · ${h(fmt(router.width,'MHz'))}</span>
      ${link(query('/clients',{band,attached:'yes'}),`${clientCount} ${clientCount===1?'client':'clients'}`,'text-link')}
      <span>${h(fmt(router.noise,'dBm'))}</span></div></article>`;
}
function meshOverview(ctx,now) {
  const rows=ctx.store.recent('mesh',now-freshAge(ctx,'mesh',200));
  const nodes=rows.filter(row=>!row.meta.iface);
  if (!nodes.length) return empty('No AiMesh node telemetry available.');
  return table(['Node','Backhaul','Wi-Fi clients','Backhaul TX / RX'],nodes.map(node=>{
    const traffic=rows.find(r=>r.ap===node.ap && r.meta.iface==='BH');
    const title=node.meta.apName || node.ap;
    return [`${h(title)}<span class="cell-sub">${h(node.meta.nodeIp || '')}</span>`,
      `${pill(node.meta.observed?'Observed':'No recent telemetry',node.meta.observed?'good':'neutral')}<span class="cell-sub">${h(node.meta.backhaul || 'Type unavailable')}</span>`,
      h(fmt(node.values.clients)),traffic?link(query('/history',{kind:'mesh',metric:'txMbps',subject:traffic.subject}),
        `${fmt(traffic.values.txMbps,'Mbps',3)} / ${fmt(traffic.values.rxMbps,'Mbps',3)}`):'—'];
  }));
}
function probeResults(ctx,now=epoch(),ignoredClients=ctx.store.ignoredClients()) {
  const samples=ctx.store.recent('probe');
  const byLabel=new Map(samples.map(row=>[row.subject,row]));
  const targets=[...ctx.config.probes];
  if (ctx.config.mode==='demo') {
    const configured=new Set(targets.map(target=>target.label));
    for (const row of samples) if (!configured.has(row.subject)) {
      targets.push({label:row.subject,...row.meta,enabled:true,simulated:true});
    }
  }
  return new Map(targets.map(target=>{
    const sample=byLabel.get(target.label);
    const matches=sample && (target.simulated || (sample.meta.host===target.host && sample.meta.method===target.method
      && (sample.meta.port===undefined || sample.meta.port===target.port)
      && (sample.meta.path===undefined || sample.meta.path===target.path)));
    const row=probeMonitored(target) && matches ? sample : undefined;
    let status='Waiting',tone='neutral',detail='Waiting for the first check.';
    if (target.suspended) {status='Suspended';detail='Monitoring is paused.';}
    else if (!target.enabled) {status='Disabled';detail='This probe is turned off.';}
    else if (row) {
      detail=row.meta.detail ?? 'No detail available.';
      if (now-row.ts>freshAge(ctx,'probe')) {status='Stale';tone='warn';}
      else if (row.values.success===undefined) {status='Unavailable';tone='warn';}
      else if (row.values.success===0) {status='Failed';tone='warn';}
      else if (row.values.loss>0 && row.values.loss>=ctx.config.thresholds.loss) {status='Packet loss';tone='warn';}
      else {status='Responding';tone='good';}
    }
    const alertsIgnored=ignoredClients.has(target.mac);
    return [target.label,{target,row,status,tone:alertsIgnored?'neutral':tone,
      detail:alertsIgnored?`${detail} Device alerts ignored.`:detail}];
  }));
}
function activeProbes(ctx,results,manage=false) {
  if (!results.length) return empty('No probes configured.');
  return table(['Probe','Result','Last checked','Latency','Loss',...(manage?['Actions']:[])],results.map(({target,row,status,tone,detail})=>[
    `${link(query('/history',{kind:'probe',subject:target.label,metric:!row || row.values.latency!==undefined?'latency':target.method==='icmp'?'loss':'success'}),target.label)}<span class="cell-sub">${h([target.host,target.method?.toUpperCase(),target.group].filter(Boolean).join(' · '))}</span>`,
    `${pill(status,tone)}<span class="cell-sub">${h(detail)}</span>`,h(row?stamp(row.ts,ctx.config.zone):'—'),
    h(fmt(row?.values.latency,'ms')),h(fmt(row?.values.loss,'%')),
    ...(manage?[target.simulated?'—':`<div class="probe-table-actions">
      <form method="post" action="/probes/suspend">${token(ctx)}<input type="hidden" name="subject" value="${h(target.label)}">
        <button name="action" value="${target.suspended?'resume':'suspend'}">${target.suspended?'Resume':'Suspend'}</button></form>
      <a class="button" href="${h(probeDeleteUrl(target.label))}" aria-label="Delete probe ${h(target.label)}">Delete</a></div>`]:[]),
  ]));
}
export function probes(ctx,params) {
  const rows=[...probeResults(ctx).values()];
  return layout(ctx,'Probes','probes',`${top('Probes','Review configured checks and their latest results.',
    link('/probes/add','Add probe','button'))}
${params.get('saved')==='yes'?'<p class="notice" role="status">Probe added.</p>':''}
${params.get('deleted')==='yes'?'<p class="notice" role="status">Probe deleted.</p>':''}
${section('All probes',activeProbes(ctx,rows,true))}`);
}
function probeForm(ctx,action,draft,error,mode,hint='') {
  return section('Probe settings',`${error?`<p class="form-message" role="alert">${h(error)}</p>`:''}
${hint?`<p class="muted">${h(hint)}</p>`:''}
<form method="post" action="${h(action)}" class="stack">${token(ctx)}
${probeFields(0,draft,undefined,mode)}<button class="primary">Save probe</button></form>`);
}
export function addProbePage(ctx,error='',fields) {
  const draft=fields?probeDraft(fields,0):{};
  return layout(ctx,'Add probe','probes',`${top('Add probe','Set up a check for a private IPv4 address.',
    link('/probes','Back to probes','button'))}
${probeForm(ctx,'/probes/add',draft,error,'add')}`);
}
export function editProbePage(ctx,target,params,error='',fields) {
  const draft=fields?probeDraft(fields,0):target;
  return layout(ctx,'Edit probe','probes',`${top('Edit probe',target.label,
    `<div class="action-row">${link(probeHistoryUrl(target.label,params),'Back to history','button')}
    ${link(probeDeleteUrl(target.label,params),'Delete probe','button danger')}</div>`)}
${probeForm(ctx,probeEditUrl(target.label,params),draft,error,'edit')}`);
}
export function deleteProbePage(ctx,target,params) {
  return layout(ctx,'Delete probe','probes',`${top('Delete probe',target.label)}
${section('Confirm deletion',`<p>This stops future checks. Existing probe history is kept.</p>
<form method="post" action="${h(probeDeleteUrl(target.label,params))}" class="action-row">${token(ctx)}
<button class="danger">Delete probe</button>${link('/probes','Cancel','button')}</form>`)}`);
}
export function dashboard(ctx,params) {
  const now=epoch(), start=now-3600;
  const list=observations(ctx.store,ctx.config,now);
  const ignored=ctx.store.ignoredObservations();
  const ignoredClients=ctx.store.ignoredClients();
  const devices=ctx.store.devices();
  const showIgnored=params.get('show')==='ignored';
  const visible=list.filter(o=>!ignored.has(o.id));
  const cards=[...visible];
  if (showIgnored) {
    const recentById=new Map(list.map(o=>[o.id,o]));
    const deviceCards=[...ignoredClients].flatMap(([mac,state])=>state.observations.length?state.observations:[{
      kind:'client',subject:mac,title:devices.get(mac)?.name || mac,ts:state.at,evidence:'Alerts and observations are ignored for this device.',
    }]);
    cards.unshift(...deviceCards,...Array.from(ignored.values(),o=>recentById.get(o.id) ?? o)
      .filter(o=>!ignoredClients.has(observationClient(o))));
  }
  const fresh=freshness('radio',ctx,now);
  const latestClients=ctx.store.latestDevices();
  const clients=latestClients.filter(row=>row.ts>=now-freshAge(ctx,'client',100));
  const clientsByBand=Map.groupBy(latestClients.filter(row=>recentlyObserved(ctx,row,now)),row=>row.band);
  const alertClients=clients.filter(row=>!ignoredClients.has(row.subject));
  const weak=alertClients.filter(row=>row.values.rssi<=ctx.config.thresholds.weak);
  const hot=alertClients.filter(row=>row.values.retry>=ctx.config.thresholds.retry);
  const probes=[...probeResults(ctx,now,ignoredClients).values()];
  const needsAttention=probes.filter(probe=>probe.tone==='warn').length;
  const waiting=probes.filter(probe=>probe.status==='Waiting').length;
  const active=ctx.store.incidents().filter(i=>i.end===null);
  const system=ctx.store.recent('system',now-freshAge(ctx,'system'))[0];
  const alert=visible.some(o=>o.level!=='Observed event' || o.title==='AiMesh telemetry gap');
  const overall=!fresh.row?.succeeded?'Starting':!fresh.ok?'Data delayed':alert?'Needs attention':'No sustained alerts';
  const data=getSeries(ctx,'radio','busy',start,now);
  const statuses=ctx.store.collection();
  const goodDate=statuses.reduce((latest,s)=>Math.max(latest,s.succeeded ?? 0),0);
  const dns=ctx.store.dnsNames(ctx.config.dnsServer);
  const arp=ctx.store.firewallArp(ctx.config.firewall.host,now);
  const {leases}=ctx.store.firewallDhcp(ctx.config.firewall.host,now);
  const affected=[...new Map([...weak,...hot].map(row=>[row.subject,row])).values()].slice(0,8);
  const latestEvents=ctx.store.eventList(now-3600,now,600)
    .filter(e=>!ignoredClients.has(e.subject))
    .filter(e=>gatewayEvent(e)||['driver-disconnect','disappearance','roam','band-change','backhaul-gap','radio-reset','dfs'].includes(e.type)).slice(0,6);
  return layout(ctx,'Network overview','overview',`${top('Network overview','Check Wi-Fi health and capture disruptions while they happen.',report(ctx))}
${ctx.config.mode==='live'&&!routerReady(ctx.config)?`<section class="notice setup-notice"><div><strong>Router configuration needed</strong><p>Open Settings to add your router and SSH credentials before collection starts.</p></div>${link('/settings','Open settings','button')}</section>`:''}
<div class="stats">${stat('Network health',overall,active.length?`${active.length} open incident${active.length===1?'':'s'}`:'No open incidents',
  overall==='Needs attention'?'warn-text':overall==='No sustained alerts'?'good-text':'',
  overall==='Needs attention'?'#recent-observations':'')}${stat('Connected clients',clients.length||freshness('client',ctx).ok?String(clients.length):'—',
  `${weak.length} weak signal · ${hot.length} elevated retries`)}${stat('Router resources',fmt(system?.values.cpu,'%'),
  `CPU · ${fmt(system?.values.memory,'%')} memory`)}${stat('Probes needing attention',probes.some(probe=>probe.row)?String(needsAttention):'—',
  waiting?`${waiting} waiting for first check`:probes.length?'Latest probe results':'No probes configured',needsAttention?'warn-text':'')}</div>
<div class="dashboard-grid">
<div class="panel-stack">
${section('Wi-Fi radios',`<div class="radio-grid">${wifiBands.map(b=>radioTile(ctx,b,radioLatest(ctx,b),list,clientsByBand.get(b)?.length ?? 0)).join('')}</div>
<div class="section-line"><h3>Channel busy</h3>${link('/history','View history','text-link')}</div>
${chart(ctx,{rows:data,from:start,to:now,unit:'%',min:0,max:100,title:'Channel busy by frequency band',markers:ctx.store.incidents(start,now)})}`)}
${section('AiMesh & backhaul',meshOverview(ctx,now))}
</div>
<div class="panel-stack">
  ${section('Incidents',`${incidentsList(ctx,ctx.store.incidents(),true)}<div class="panel-link">${link('/incidents','View all incidents','text-link')}</div>`)}
  ${ctx.config.firewall.host?section('pfSense firewall',`<p>${h(ctx.config.firewall.name)} · ${h(ctx.config.firewall.host)}</p>
    ${link('/pfsense','Firewall and gateway status','button')}`):''}
${section('Clients to check',affected.length?table(['Device','AP and band','RSSI','Retries / packet'],affected.map(row=>{
  const {ip}=clientAddress(row,arp,leases);
  const name=devices.get(row.subject)?.name || dns.get(dnsIdentity(row.subject,ip))?.hostname
    || clientLease(leases,row.subject,ip)?.hostname || row.meta.name || row.subject;
  return [link(detailUrl(row.subject),name),h(`${row.meta.apName||row.ap} · ${row.band}`),
    h(fmt(row.values.rssi,'dBm')),h(fmt(row.values.retry,'',2))];
})):empty('No current client readings crossed the signal or retry threshold.'))}
</div>
${section('Active probes',activeProbes(ctx,probes),'span-two')}
${section('Recent observations',`<div class="action-row">${link(showIgnored?'/#recent-observations':'/?show=ignored#recent-observations',
  showIgnored?'Hide ignored observations':'Show ignored observations','button')}</div>
${observationCards(ctx,cards.slice(0,10),{ignored,ignoredClients,showIgnored})}`,'span-two','recent-observations')}
${section('Recent connection and driver events',showEvents(ctx,latestEvents))}
${section('Data collection',`<p class="muted">Last successful sample ${h(goodDate?stamp(goodDate,ctx.config.zone):'—')}</p>
  ${statuses.length?table(['Source','Last successful','Status'],statuses.map(s=>[
    h(s.source.startsWith('pf:')?'pfSense · '+pfLabel(s.source):s.source),h(s.succeeded?stamp(s.succeeded,ctx.config.zone):'—'),s.error?`${pill('Degraded','warn')}<span class="cell-sub">${h(s.error)}</span>`
      :freshness(s.source,ctx).ok?pill('Current','good'):pill('Stale','neutral'),
  ]),'class="collection-table"'):empty()}`)}
</div>`);
}
function visibleClients(ctx) {
  const saved=ctx.store.devices(), latest=ctx.store.latestDevices();
  const dns=ctx.store.dnsNames(ctx.config.dnsServer);
  const current=new Map(latest.map(row=>[row.subject,row]));
  const now=epoch();
  const arp=ctx.store.firewallArp(ctx.config.firewall.host,now);
  const dhcp=ctx.store.firewallDhcp(ctx.config.firewall.host,now);
  return [...new Set([...current.keys(),...saved.keys()])].map(mac=>{
    const row=current.get(mac);
    const address=clientAddress(row ?? {subject:mac,meta:{}},arp,dhcp.leases);
    const lease=clientLease(dhcp.leases,mac,address.ip);
    const reservation=clientLease(dhcp.reservations,mac,address.ip);
    const dnsName=dns.get(dnsIdentity(mac,address.ip))?.hostname;
    const hostname=dnsName || lease?.hostname || reservation?.hostname;
    const hostnameSource=dnsName?'Reverse DNS':lease?.hostname?'pfSense DHCP lease':reservation?.hostname?'pfSense DHCP reservation':'';
    return {mac,profile:saved.get(mac) ?? {},row,address,hostname,hostnameSource,
      leases:dhcp.leases.get(mac) ?? [],reservations:dhcp.reservations.get(mac) ?? [],
      manufacturer:clientManufacturer(mac,row?.meta.vendor),lastSeen:row?.meta.lastSeen ?? row?.ts,
      active:!!row && recentlyObserved(ctx,row,now)};
  });
}
const deviceLabel=record=>record.profile.name || record.hostname || record.row?.meta.name || record.mac;
const addressSource=(address,zone)=>address.checked?`${address.source} · ${stamp(address.checked,zone)}`:'';
export function clientProbePage(ctx,mac,error='',fields) {
  const record=visibleClients(ctx).find(client=>client.mac===mac);
  if (!record) return null;
  const name=deviceLabel(record);
  const address=record.address.ip;
  const used=new Set(ctx.config.probes.map(probe=>probe.label));
  let label=name.slice(0,60);
  for (let suffix=2;used.has(label);suffix++) label=`${name.slice(0,60-String(suffix).length-3)} (${suffix})`;
  const draft=fields?probeDraft(fields,0):{label,host:lanAddress(address)?address:'',method:'icmp',group:'wireless'};
  const back=detailUrl(mac);
  return layout(ctx,'Add client probe','probes',`${top('Add client probe',name,link(back,'Back to client','button'))}
${probeForm(ctx,`${back}/probe`,{...draft,mac},error,'client',draft.host?'':'Enter the client’s private IPv4 address to add a probe.')}`);
}
const clientSort={
  device:deviceLabel,hostname:r=>r.hostname,mac:r=>r.mac,manufacturer:r=>r.manufacturer,
  ap:r=>r.row?.meta.apName || r.row?.ap,band:r=>r.row?.band,last:r=>r.lastSeen,
  signal:r=>r.row?.values.rssi,tx:r=>r.row?.values.txRate,rx:r=>r.row?.values.rxRate,
};
const collation=new Intl.Collator('en-US',{numeric:true,sensitivity:'base'});
function compareColumn(left,right,dir) {
  const missingLeft=left==null || left==='',missingRight=right==null || right==='';
  if (missingLeft || missingRight) return Number(missingLeft)-Number(missingRight);
  const difference=typeof left==='number'?left-right:collation.compare(left,right);
  return difference*(dir==='asc'?1:-1);
}
function signalReading(value,weak) {
  if (!Number.isFinite(value)) return '—';
  const level=value<=weak?'Weak':value>=weak+5?'Good':'Fair';
  return `<span class="signal-reading signal-${level.toLowerCase()}">${h(fmt(value,'dBm'))}<span class="signal-label">, ${level}</span></span>`;
}
export function clients(ctx,params) {
  const all=visibleClients(ctx);
  const needle=(params.get('q') ?? '').slice(0,100).toLowerCase();
  const ap=params.get('ap') ?? '';
  const attached=params.get('attached') ?? '';
  const bandOptions=[...new Set([...wifiBands,...all.map(client=>client.row?.band).filter(Boolean)])];
  const requestedBand=params.get('band');
  const band=bandOptions.includes(requestedBand)?requestedBand:'';
  const sort=Object.hasOwn(clientSort,params.get('sort'))?params.get('sort'):'';
  const dir=['asc','desc'].includes(params.get('dir'))?params.get('dir'):sort==='last'?'desc':'asc';
  const order=(a,b)=>{
    if (!sort) return Number(b.active)-Number(a.active)||collation.compare(deviceLabel(a),deviceLabel(b));
    return compareColumn(clientSort[sort](a),clientSort[sort](b),dir)||collation.compare(a.mac,b.mac);
  };
  const visible=all.filter(i=>(!ap || i.row?.ap===ap) && (!band || i.row?.band===band)
    && (attached!=='yes'||i.active) && (attached!=='no'||!i.active)
    && (!needle || [deviceLabel(i),i.hostname,i.manufacturer,i.mac,i.address.ip,i.profile.location,i.profile.type,
      ...[...i.leases,...i.reservations].flatMap(row=>[row.ip,row.hostname,row.description]),
    ].some(x=>x?.toLowerCase().includes(needle)))).sort(order);
  const names=apNames(ctx.store);
  const header=(key,label)=>({label,direction:sort===key?dir:'',href:query('/clients',{
    q:needle,ap,band,attached,sort:key,dir:sort===key?(dir==='asc'?'desc':'asc'):key==='last'?'desc':'asc',
  })});
  return layout(ctx,'Wireless clients','clients',`${top('Wireless clients','Compare associations on the main router and AiMesh access points.',report(ctx))}
${section('Device roster',`<form class="filters" method="get" action="/clients">
  <label>Find a device<input name="q" placeholder="Hostname, name, IP, or MAC" value="${h(needle)}"></label>
  ${sort?`<input type="hidden" name="sort" value="${h(sort)}"><input type="hidden" name="dir" value="${dir}">`:''}
  <label>Access point<select name="ap">${option('','All access points',ap)}${[...names].map(([id,l])=>option(id,l,ap)).join('')}</select></label>
  <label>Band<select name="band">${option('','All bands',band)}${bandOptions.map(value=>option(value,value,band)).join('')}</select></label>
  <label>Connection<select name="attached">${option('','All known devices',attached)}${option('yes','Recently observed',attached)}
    ${option('no','Not recently observed',attached)}</select></label>
  <button type="submit">Apply filters</button></form>
  <p class="muted">${visible.length} of ${all.length} known devices · ${visible.filter(i=>i.active).length} recently observed</p>
  ${visible.length?table([header('device','Device'),header('hostname','Hostname'),header('mac','MAC address'),
    header('manufacturer','Manufacturer'),header('ap','Access point'),header('band','Band'),header('signal','Signal'),
    header('tx','TX PHY rate'),header('rx','RX PHY rate'),header('last','Last seen')],visible.map(i=>{
    const r=i.row,m=r?.meta,v=r?.values;
    return [`${link(detailUrl(i.mac),deviceLabel(i))}<span class="cell-sub">${h([i.address.ip,
       addressSource(i.address,ctx.config.zone),i.profile.location].filter(Boolean).join(' · '))}</span>`,
      `${h(i.hostname || '—')}${i.hostnameSource.startsWith('pfSense')?`<span class="cell-sub">${h(i.hostnameSource)}</span>`:''}`,
      h(i.mac),h(i.manufacturer || '—'),
      m?`${h(m.apName || r.ap)}${i.active?'':`<span class="cell-sub">Last observed here</span>`}`:'—',
      h(r?.band || '—'),signalReading(v?.rssi,ctx.config.thresholds.weak),h(fmt(v?.txRate,'Mbps')),h(fmt(v?.rxRate,'Mbps')),
      h(stamp(i.lastSeen,ctx.config.zone))];
  })):empty('No devices match these filters.')}`)}`);
}
function clientDhcp(ctx,record) {
  const zone=ctx.config.zone;
  const rows=[
    ...record.leases.map(row=>['Lease',row.ip,row.hostname,row.iface || row.backend,row.start?stamp(row.start,zone):'',
      row.end>=253402300799?'Never':stamp(row.end,zone)]),
    ...record.reservations.map(row=>['Reservation',row.ip,row.hostname,row.iface || row.backend,row.description,'']),
  ];
  if (rows.length) return section('pfSense DHCP',table(['Type','IPv4 address','Hostname','Interface or server','Lease start or description','Lease expires'],
    rows.map(row=>row.map(value=>h(value || '—')))));
  if (!ctx.config.firewall.host) return '';
  const last=ctx.store.collection().find(row=>row.source==='pf:leases');
  return section('pfSense DHCP',`${empty('No current DHCP lease or reservation matches this MAC address.')}
    ${last?.error?`<p class="muted">Last lease check · ${h(last.error)}</p>`:''}
    ${last?.succeeded?`<p class="muted">Last successful lease collection · ${h(stamp(last.succeeded,zone))}</p>`:''}`);
}
export function clientDetail(ctx,mac,params) {
  const record=visibleClients(ctx).find(r=>r.mac===mac);
  if (!record) return null;
  const ignoredClients=ctx.store.ignoredClients();
  const ignored=ignoredClients.has(mac);
  const r=record.row, profile=record.profile, v=r?.values, meta=r?.meta ?? {};
  const times=timeRange(ctx,params,'6h');
  const key=Object.hasOwn(metrics.client,params.get('metric'))?params.get('metric'):'rssi';
  const [metricTitle,unit]=metrics.client[key];
  const probes=ctx.store.recent('probe').filter(p=>p.meta.mac===mac);
  const linked=[...probeResults(ctx,epoch(),ignoredClients).values()].filter(result=>result.target.mac===mac);
  const pSeries=probes.slice(0,6).flatMap(p=>getSeries(ctx,'probe','latency',times.from,times.to,{subject:p.subject}));
  const lossSeries=probes.slice(0,6).flatMap(p=>getSeries(ctx,'probe','loss',times.from,times.to,{subject:p.subject}));
  const marks=ctx.store.incidents(times.from,times.to);
  const related=ctx.store.incidents().filter(i=>{
    let list;
    try {list=JSON.parse(i.devices);} catch {return false;}
    return list.includes(mac);
  });
  const label=deviceLabel(record);
  const fields=['name','type','location','priority','notes'];
  const address=record.address;
  const ignoredObservations=ctx.store.ignoredObservations();
  const cards=ignored?[]:observations(ctx.store,ctx.config,epoch(),mac)
    .filter(observation=>!ignoredObservations.has(observation.id)).slice(0,24);
  return layout(ctx,label,'clients',`${top(label,[mac,address.ip,addressSource(address,ctx.config.zone)].filter(Boolean).join(' · '),
    `<div class="action-row">${ignored?pill('Ignored','neutral'):''}${link('/clients','All clients','button')}</div>`)}
<div class="stats">${stat('Association',meta.apName || '—',r?`${r.band} · ${record.active?'Recently observed':'Last seen '+stamp(meta.lastSeen??r.ts,ctx.config.zone)}`:'Awaiting association')}
  <div class="stat"><span class="stat-label">Signal</span><strong>${signalReading(v?.rssi,ctx.config.thresholds.weak)}</strong>
    <span class="stat-foot">Estimated SNR ${h(fmt(v?.snr,'dB'))}</span></div>
  ${stat('PHY link rates',fmt(v?.txRate,'Mbps'),`RX ${fmt(v?.rxRate,'Mbps')}`)}
  ${stat('Retries per packet',fmt(v?.retry,'',2),`${fmt(v?.txFail,'/s',2)} TX failures`)}</div>
<div class="dashboard-grid">
<div class="panel-stack">
${section('Connection measurements',`<form class="filters" method="get">${rangeInputs(ctx,times)}<label>Measurement<select name="metric">
  ${Object.entries(metrics.client).map(([m,[l]])=>option(m,l,key)).join('')}</select></label><button>Apply</button></form>
  ${times.error?`<p class="form-message" role="alert">${h(times.error)}</p>`:''}
  ${chart(ctx,{rows:getSeries(ctx,'client',key,times.from,times.to,{subject:mac}),...times,unit,
    title:metricTitle,markers:marks,gap:100,duration:key==='age',signalDirection:key==='rssi'})}
  <p class="muted">${h([meta.iface,meta.auth,meta.protocol,meta.powerSave,meta.source].filter(Boolean).join(' · '))}</p>`)}
${clientDhcp(ctx,record)}
${section('Associated incidents',incidentsList(ctx,related))}
${section('Observations',`<form method="post" action="/observations/visibility" class="action-row">${token(ctx)}
  <input type="hidden" name="client" value="${h(mac)}"><input type="hidden" name="return" value="client">
  <button${ignored?' class="ignore-active"':''} name="action" value="${ignored?'restore':'ignore'}">${ignored?'Clear ignore state':'Ignore alerts and observations'}</button></form>
  ${ignored?empty('Alerts and observations are ignored for this device.'):observationCards(ctx,cards)}`,'','observations')}
</div>
<div class="panel-stack">
${section('Device settings',`<dl class="device-identity"><dt>Hostname</dt><dd>${h(record.hostname || '—')}</dd>
  ${record.hostnameSource.startsWith('pfSense')?`<dt>Hostname source</dt><dd>${h(record.hostnameSource)}</dd>`:''}
  <dt>Manufacturer</dt><dd>${h(record.manufacturer || '—')}</dd></dl>
  <form class="stack" method="post" action="${detailUrl(mac)}">${token(ctx)}
  ${fields.map(field=>`<label>${h(field==='name'?'Friendly name':field[0].toUpperCase()+field.slice(1))}
    ${field==='notes'?`<textarea name="notes" maxlength="1000">${h(profile.notes)}</textarea>`
      :`<input name="${field}" value="${h(profile[field])}" maxlength="120">`}</label>`).join('')}
  <button class="primary">Save device</button></form>`)}
${section('Active monitoring',`<div class="action-row">${link(`${detailUrl(mac)}/probe`,'Add probe','button')}</div>
${linked.length?activeProbes(ctx,linked):empty('No probes are linked to this client.')}
${pSeries.length?chart(ctx,{rows:pSeries,...times,unit:'ms',title:'Probe response time',markers:marks,gap:100}):''}
${lossSeries.length?chart(ctx,{rows:lossSeries,...times,unit:'%',title:'Probe packet loss',markers:marks,gap:100,min:0,max:100}):''}`)}
${section('Connection history',showEvents(ctx,ctx.store.eventList(times.from,times.to,100,mac)))}
</div>
</div>`);
}
function historyChart(ctx,times,filters,options) {
  const graph=chart(ctx,{...times,...options});
  if (times.range==='custom' || times.error) return graph;
  const duration=durationRanges[times.range];
  const period=rangeLabels[times.range].replace(/^Last /,'');
  const arrow=(end,label,glyph)=>{
    const icon=`<span aria-hidden="true">${glyph}</span>`;
    if (end<1 || end>epoch()) {
      return `<button type="button" class="history-arrow" aria-label="${label}" title="${label}" disabled>${icon}</button>`;
    }
    const href=query('/history',{range:times.range,...filters,end})+'#history-measurement';
    return `<a class="button history-arrow" href="${h(href)}" aria-label="${label}" title="${label}">${icon}</a>`;
  };
  const window=times.anchor?`<p class="muted history-window">${h(stamp(times.from,ctx.config.zone))} – ${h(stamp(times.to,ctx.config.zone))}</p>`:'';
  return `${window}<div class="history-chart-navigation">${arrow(times.to-duration,`Previous ${period}`,'←')}
    <div class="history-chart-plot">${graph}</div>${arrow(times.to+duration,`Next ${period}`,'→')}</div>`;
}
export function history(ctx,params) {
  const times=timeRange(ctx,params);
  const eventsRequested=params.get('kind')==='events';
  const kind=Object.hasOwn(metrics,params.get('kind'))?params.get('kind'):'radio';
  const key=Object.hasOwn(metrics[kind],params.get('metric'))?params.get('metric'):Object.keys(metrics[kind])[0];
  const target=(params.get('subject') ?? '').slice(0,150);
  const ap=(params.get('ap') ?? '').slice(0,80);
  const band=(params.get('band') ?? '').slice(0,30);
  const [title,unit]=metrics[kind][key];
  const names=apNames(ctx.store),devices=ctx.store.devices();
  if (ctx.config.firewall.host) names.set(ctx.config.firewall.host,ctx.config.firewall.name);
  if (ap && !names.has(ap)) names.set(ap,ap);
  const subjectChoices=new Set(ctx.store.subjects(kind,times.from,times.to).map(row=>row.subject));
  if (target) subjectChoices.add(target);
  let edit='';
  if (kind==='probe') {
    for (const probe of ctx.config.probes) subjectChoices.add(probe.label);
    if (ctx.config.probes.some(probe=>probe.label===target)) {
      edit=link(probeEditUrl(target,params),'Edit probe','button');
    }
  }
  const subjects=[...subjectChoices].sort();
  const useTarget=target || (kind==='client' || kind==='interface' ? subjects[0] ?? '' : '');
  const rows=eventsRequested?[]:getSeries(ctx,kind,key,times.from,times.to,{subject:useTarget,ap,band});
  const markers=ctx.store.incidents(times.from,times.to);
  const actions=edit?`<div class="action-row">${edit}${report(ctx)}</div>`:report(ctx);
  return layout(ctx,'History','history',`${top('Network history','Trace a metric across time and open incident markers on the chart.',actions)}
${edit && params.get('saved')==='yes'?'<p class="notice" role="status">Probe saved.</p>':''}
${section(eventsRequested?'Connection and system events':title,`<form class="filters" action="/history" method="get">
  ${rangeInputs(ctx,times)}
  <label>Source<select name="kind" data-kind>${[...Object.keys(metrics),'events'].map(k=>option(k,sourceLabel(k),eventsRequested?'events':kind)).join('')}</select></label>
  ${eventsRequested?'':`<label>Measurement<select name="metric">${Object.entries(metrics[kind]).map(([k,[name]])=>option(k,name,key)).join('')}</select></label>
  <label>Target<select name="subject">${option('','All targets',useTarget)}${subjects.map(s=>option(s,devices.get(s)?.name || s,useTarget)).join('')}</select></label>
  <label>Access point or collector<select name="ap">${option('','All sources',ap)}${[...names].map(([id,l])=>option(id,l,ap)).join('')}</select></label>
  <label>Band<select name="band">${['','2.4 GHz','5 GHz','Ethernet'].map(b=>option(b,b||'All bands',band)).join('')}</select></label>`}
  <button type="submit">Apply filters</button></form>
  ${times.error?`<p class="form-message" role="alert">${h(times.error)}</p>`:''}
  ${eventsRequested?showEvents(ctx,ctx.store.eventList(times.from,times.to,500)):historyChart(ctx,times,{kind,metric:key,subject:useTarget,ap,band},{rows,unit,title,markers,
    min:key==='busy'||key==='loss'?0:undefined,max:key==='busy'||key==='loss'?100:undefined,summary:tierInfo,
    duration:kind==='client'&&key==='age',showRange:true,
    gap:times.range==='1y'?7200:times.range==='90d'?1200:freshAge(ctx,kind,65)})}
  <div class="panel-link">${link(query('/storage',{range:times.range,end:times.anchor,from:timeField(times.from,ctx.config.zone),to:timeField(times.to,ctx.config.zone)}),'Export data in this range','text-link')}</div>`,'','history-measurement')}
${eventsRequested?'':section('Recent network events',showEvents(ctx,ctx.store.eventList(times.from,times.to,500)
  .filter(e=>gatewayEvent(e)||isDhcpEvent(e)||['roam','band-change','channel-change','dfs','backhaul-gap','backhaul-reconnect','radio-reset'].includes(e.type)).slice(0,40)))}`);
}
export function incidents(ctx) {
  const all=ctx.store.incidents();
  return layout(ctx,'Incidents','incidents',`${top('Incidents','Mark when a disturbance happens and return later to review the evidence.',report(ctx))}
<div class="dashboard-grid">${section('Open incidents',incidentsList(ctx,all.filter(i=>i.end===null)))}
${section('Resolved incidents',incidentsList(ctx,all.filter(i=>i.end!==null)))}</div>`);
}
const incidentViewKeys=['kind','metric','subject','sort','dir','comparisonBand','comparisonMetric'];
function incidentComparison(ctx,incident,params,a,chart) {
  const columns=[
    ['measurement','Measurement'],['band','Band'],['before','Before'],['baseline','Baseline'],
    ['during','During'],['after','After'],['samples','Samples during / baseline'],
  ];
  const bandOptions=new Map(), metricOptions=new Map();
  const rows=a.results.map(row=>{
    const band=row.band || 'none', metric=`${row.kind}.${row.key}`;
    const measurement=`${row.title} · ${row.label}`;
    const values=[row.before,row.baseline,row.during,row.after];
    bandOptions.set(band,row.band || 'No band');
    metricOptions.set(metric,row.title);
    return {band,metric,values:[measurement,row.band,...values,row.n],baselineCount:row.baselineCount,
      cells:[measurement,row.band || '—',...values.map(value=>fmt(value,metrics[row.kind][row.key]?.[1],2)),
        `${row.n} / ${row.baselineCount} · ${row.confidence}`]};
  });
  const sort=params.get('sort');
  const index=columns.findIndex(([key])=>key===sort);
  const dir=params.get('dir')==='desc'?'desc':'asc';
  const requestedBand=params.get('comparisonBand'), requestedMetric=params.get('comparisonMetric');
  const comparisonBand=bandOptions.has(requestedBand)?requestedBand:'';
  const comparisonMetric=metricOptions.has(requestedMetric)?requestedMetric:'';
  const headers=columns.map(([key,label])=>({
    label,direction:sort===key?dir:'',
    href:query(incidentUrl(incident.id),{...chart,sort:key,dir:sort===key && dir==='asc'?'desc':'asc',
      comparisonBand,comparisonMetric,view:'full'})+'#baseline-comparison',
  }));
  const filtered=rows.filter(row=>(!comparisonBand || row.band===comparisonBand) && (!comparisonMetric || row.metric===comparisonMetric));
  if (index>=0) filtered.sort((x,y)=>compareColumn(x.values[index],y.values[index],dir)
    || (sort==='samples'?compareColumn(x.baselineCount,y.baselineCount,dir):0));
  const display=filtered.slice(0,60).map(row=>row.cells.map(h));
  const options=(choices,selected)=>[...choices].sort(([,a],[,b])=>collation.compare(a,b))
    .map(([key,label])=>option(key,label,selected)).join('');
  return section('Comparison with baseline',`<p class="muted">Baseline ${h(stamp(a.baselineStart,ctx.config.zone))} to ${h(stamp(a.baselineEnd,ctx.config.zone))}. Other reported incident periods are excluded.</p>
    ${rows.length?`<form class="filters" action="${incidentUrl(incident.id)}#baseline-comparison" data-comparison-filters>
      ${Object.entries({...chart,view:'full',...(index>=0?{sort,dir}:{})}).map(([name,value])=>`<input type="hidden" name="${name}" value="${h(value)}">`).join('')}
      <label>Band<select name="comparisonBand">${option('','All bands',comparisonBand)}${options(bandOptions,comparisonBand)}</select></label>
      <label>Measurement type<select name="comparisonMetric">${option('','All measurements',comparisonMetric)}${options(metricOptions,comparisonMetric)}</select></label>
      <button type="submit">Apply filters</button></form>
      <p class="muted" role="status" data-comparison-count>${display.length} of ${filtered.length} comparisons</p>
      ${table(headers,display)}
      <p class="empty" data-comparison-empty${filtered.length?' hidden':''}>No comparisons match these filters.</p>
      <template data-comparison-rows>${h(JSON.stringify(rows))}</template>`:empty('Collect more measurements around the incident to build a comparison.')}`,
    'span-two','baseline-comparison');
}
function incidentTimelineSelection(params) {
  const kind=Object.hasOwn(metrics,params.get('kind'))?params.get('kind'):'radio';
  const metric=Object.hasOwn(metrics[kind],params.get('metric'))?params.get('metric'):Object.keys(metrics[kind])[0];
  return {kind,metric,subject:(params.get('subject') ?? '').slice(0,150)};
}
export function incidentTimeline(ctx,incident,params,times=incidentWindows(incident)) {
  const {kind:chartKind,metric:chartKey,subject:selected}=incidentTimelineSelection(params);
  const [caption,unit]=metrics[chartKind][chartKey];
  const subjects=[...new Set(ctx.store.subjects(chartKind,times.from,times.to).map(r=>r.subject))].sort();
  const devices=ctx.store.devices();
  const chartSubject=selected || (chartKind==='client' || chartKind==='interface'
    ? incident.devices.find(mac=>subjects.includes(mac)) ?? subjects[0] ?? '' :'');
  const main=chart(ctx,{rows:getSeries(ctx,chartKind,chartKey,times.from,times.to,{subject:chartSubject},true),
    from:times.from,to:times.to,title:caption,unit,markers:[incident],gap:freshAge(ctx,chartKind,90),
    min:chartKey==='busy'||chartKey==='loss'?0:undefined,max:chartKey==='busy'||chartKey==='loss'?100:undefined,
    duration:chartKind==='client'&&chartKey==='age'});
  const comparisonParams=incidentViewKeys.slice(3);
  return section('Incident timeline',`<form class="filters" method="get" action="${incidentUrl(incident.id)}" data-incident-timeline>
${comparisonParams.map(key=>`<input type="hidden" name="${key}" value="${h(params.get(key))}">`).join('')}
${params.get('view')==='full'?'<input type="hidden" name="view" value="full">':''}
<label>Source<select name="kind" data-kind>${Object.keys(metrics).map(k=>option(k,sourceLabel(k),chartKind)).join('')}</select></label>
<label>Measurement<select name="metric">${Object.entries(metrics[chartKind]).map(([k,[name]])=>option(k,name,chartKey)).join('')}</select></label>
<label>Target<select name="subject">${option('','All targets',chartSubject)}${subjects.map(s=>option(s,devices.get(s)?.name||s,chartSubject)).join('')}</select></label>
<button>Apply</button><span class="muted" role="status" data-timeline-status></span></form><h3>${h(caption)}</h3>${main}`,'span-two','incident-timeline');
}
export function incidentPanels(ctx,incident,params) {
  const a=incidentAnalysis(ctx.store,incident);
  const own=visibleClients(ctx).sort((p,q)=>deviceLabel(p).localeCompare(deviceLabel(q)));
  return `<div class="dashboard-grid">
${incidentTimeline(ctx,incident,params,a)}
${section('Possible contributing factors',a.factors.length?observationCards(ctx,a.factors):empty('The available evidence is insufficient to identify a contributing factor.'),'span-two')}
${incidentComparison(ctx,incident,params,a,incidentTimelineSelection(params))}
${section('Relevant system and wireless events',showEvents(ctx,a.events.slice(0,150)))}
${section('Incident details',`<form class="stack" method="post" action="${incidentUrl(incident.id)}">${token(ctx)}
<label>Description<input name="description" maxlength="200" value="${h(incident.description)}"></label>
<div class="split"><label>Start time<input name="start" required maxlength="28" value="${h(timeField(incident.start,ctx.config.zone))}"></label>
<label>End time<input name="end" maxlength="28" value="${h(timeField(incident.end,ctx.config.zone))}"></label></div>
<div class="split"><label>Frequency band<select name="band">${bands.map(b=>option(b,b,incident.band)).join('')}</select></label>
<label>Severity<select name="severity">${severities.map(s=>option(s,s,incident.severity)).join('')}</select></label></div>
<fieldset><legend>Symptoms</legend><div class="choice-list">${symptoms.map(s=>checkbox('symptom',s,s,incident.symptoms.includes(s))).join('')}</div></fieldset>
<fieldset><legend>Affected devices</legend><div class="choice-list">${own.length?own.map(d=>checkbox('device',d.mac,deviceLabel(d),incident.devices.includes(d.mac))).join(''):empty('Waiting for the device roster.')}</div></fieldset>
<label>Additional notes<textarea name="notes" maxlength="3000">${h(incident.notes)}</textarea></label>
<button class="primary">Save incident</button></form>
<div class="panel-link">${link(`${incidentUrl(incident.id)}/export`,'Download incident JSON','text-link')} · ${link(`${incidentUrl(incident.id)}/delete`,'Delete incident','text-link')}</div>`)}
</div>`;
}
export function incidentDetail(ctx,incident,params) {
  const state=incident.end===null?'Open':'Resolved';
  const viewParams=Object.fromEntries(incidentViewKeys.map(key=>[key,params.get(key)]));
  const viewUrl=view=>query(incidentUrl(incident.id),{...viewParams,view});
  const content=params.get('view')==='full'?incidentPanels(ctx,incident,params):
    `<div data-incident-analysis="${h(viewUrl('analysis'))}" aria-busy="true">
      <p class="notice" role="status">Loading incident analysis. Longer incidents may take a moment.</p>
      <p data-incident-fallback hidden>${link(viewUrl('full'),'Load full incident page','button')}</p>
      <noscript><p>${link(viewUrl('full'),'Load full incident page','button')}</p></noscript>
    </div>`;
  return layout(ctx,incident.description || 'Network problem','incidents',`${top(incident.description || 'Network problem',
    `${state} · Reported ${stamp(incident.reported,ctx.config.zone)}`,incident.end===null
      ?`<form action="${incidentUrl(incident.id)}/resolve" method="post">${token(ctx)}<button class="primary">Mark resolved now</button></form>`
      :link('/incidents','All incidents','button'))}
<div class="stats">${stat('Start time',stamp(incident.start,ctx.config.zone),incident.band)}
${stat('End time',incident.end===null?'In progress':stamp(incident.end,ctx.config.zone),incident.severity)}
${stat('Investigation context',`${incident.before_s/60}m / ${incident.after_s/60}m`,'Before / after the incident')}
${stat('Affected devices',String(incident.devices.length),incident.symptoms.length?`${incident.symptoms.length} recorded symptoms`:'No symptoms entered')}</div>
${content}`);
}
export function storage(ctx,params) {
  const t=timeRange(ctx,params,'24h');
  const values={range:t.range,end:t.anchor,from:timeField(t.from,ctx.config.zone),to:timeField(t.to,ctx.config.zone)};
  const list=ctx.store.captures(t.from,t.to);
  return layout(ctx,'Storage','storage',`${top('Storage and exports','Download telemetry, inspect raw diagnostics, or back up the SQLite database.')}
<div class="dashboard-grid">
${section('Export telemetry',`<form class="filters" method="get">${rangeInputs(ctx,t)}<button>Set range</button></form>
${t.error?`<p class="form-message" role="alert">${h(t.error)}</p>`:''}
<div class="action-row">${link(query('/download.csv',values),'Download CSV','button')}${link(query('/download.json',values),'Download JSON','button')}</div>`)}
${section('Backup and retention',`<p>Incident windows and their baseline evidence are retained until you delete the incident.</p>
${table(['Tier','Retained days'],[['Raw',ctx.config.retention.raw/86400],['1 minute',ctx.config.retention.minute/86400],
  ['5 minutes',ctx.config.retention.fiveMinute/86400],['1 hour',ctx.config.retention.hour/86400]])}
<div class="panel-link">${link('/backup','Download SQLite backup','button')}</div>`)}
${section('Raw router diagnostics',list.length?table(['Captured','Groups','Download'],list.map(row=>[
  h(stamp(row.ts,ctx.config.zone)),h(row.source),link(query('/capture',{ts:row.ts,source:row.source}),'Text'),
])):empty('No retained raw SSH captures in this time range.'),'span-two')}
</div>`);
}
export function message(ctx,title,detail,href='/',caption='Return to overview') {
  return layout(ctx,title,'',top(title,detail,link(href,caption,'button')));
}
export function confirmDelete(ctx,incident) {
  return layout(ctx,'Delete incident','incidents',`${top('Delete incident','Its recorded measurements will return to the ordinary retention schedule.')}
  ${section(incident.description || 'Network problem',`<div class="action-row"><form method="post">${token(ctx)}<button class="danger">Delete incident</button></form>${link(incidentUrl(incident.id),'Cancel','button')}</div>`)}`);
}
