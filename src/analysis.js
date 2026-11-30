import { createHash } from 'node:crypto';
import { epoch } from './metrics.js';
import { dnsIdentity } from './dns.js';
import { isDhcpEvent } from './dhcp.js';
import { macPattern } from './config.js';
import { probeMonitored } from './probes.js';

const identity = row => `${row.kind}|${row.subject}|${row.ap}|${row.band}`;
const observationId=(...parts)=>createHash('sha256').update(JSON.stringify(parts)).digest('hex');
export const rules=[
  ['radio','busy','busy','high','Sustained channel congestion','Compare a wired control with affected clients. Inspect neighboring channel activity before changing channel settings.'],
  ['radio','retry','retry','high','Radio retransmissions are elevated','Compare retry changes with channel busy and client RSSI.'],
  ['client','retry','retry','high','Client retransmissions are elevated','Inspect this device’s signal, band, and AP, then compare other clients on the same AP.'],
  ['client','rssi','weak','low','Weak client signal','Compare RSSI at the same band and AP after adjusting placement.'],
  ['system','cpu','cpu','high','Sustained router CPU load','Compare the router resource and wired probe histories over the same interval.'],
  ['system','memory','memory','high','Sustained router memory use','Review system log events and memory trends before changing services.'],
  ['probe','latency','latency','high','Elevated response time','Compare the target with a wired control using the same probe method.'],
  ['probe','loss','loss','high','ICMP packet loss','Check an application or TCP probe for the same device if it may sleep or limit ICMP.'],
  ['mesh','rssi','backhaulRssi','low','Weak backhaul signal','Check the node location and compare a wired or alternate backhaul if available.'],
  ['mesh','throughput','backhaulMbps','high','Backhaul traffic crossed its configured threshold','Compare the measured traffic with the link capacity and check for correlated probe degradation.'],
  ['gateway','loss','loss','high','pfSense gateway packet loss','Compare the gateway loss with the local wired probe and Wi-Fi measurements.'],
];
const reading=(row,key)=>key==='throughput'
  ? Number.isFinite(row.values.txMbps)&&Number.isFinite(row.values.rxMbps)?row.values.txMbps+row.values.rxMbps:undefined
  : row.values[key];
const print=value=>Number.isFinite(value)?Number(value.toFixed(2)).toString():'—';
const label=(row,names,dns)=> names.get(row.subject)?.name
  || dns.get(dnsIdentity(row.subject,row.meta.ip?.trim()))?.hostname || row.meta.name || row.meta.apName || row.subject;

export function observationClient(observation) {
  const mac=observation.clientMac || (observation.kind==='client'?observation.subject:'');
  return macPattern.test(mac ?? '')?mac.toUpperCase():'';
}

export function observations(store,config,now=epoch(),subject='') {
  const ignored=store.ignoredClients();
  if (ignored.has(subject)) return [];
  const rows=store.raw(now-900,now,undefined,subject,15000);
  const grouped=new Map();
  const names=store.devices();
  const dns=store.dnsNames(config.dnsServer);
  const probes=new Map(config.probes.map(target=>[target.label,target]));
  for (const row of rows) {
    const key=identity(row);
    grouped.set(key,[...(grouped.get(key) ?? []),row].slice(-32));
  }
  const observations=[];
  const affected=new Map();
  const min=Math.ceil(config.thresholds.sustained);
  for (const records of grouped.values()) {
    const last=records.at(-1);
    if (last.kind==='gateway' && last.ap!==config.firewall.host) continue;
    const target=last.kind==='probe'?probes.get(last.subject):undefined;
    if (last.kind==='probe' && (target?!probeMonitored(target):config.mode!=='demo')) continue;
    const clientMac=last.kind==='client'?last.subject:last.kind==='probe'?target?.mac ?? last.meta.mac:'';
    if (ignored.has(clientMac)) continue;
    const interval=(config.intervals[last.kind] ?? config.intervals.client)/1000;
    if (now-last.ts>Math.max(180,interval*2.1)) continue;
    for (const [kind,key,setting,direction,title,action] of rules) {
      if (last.kind!==kind) continue;
      if (key==='throughput' && last.meta.iface!=='BH') continue;
      const lastReadings=records.filter(row=>Number.isFinite(reading(row,key))).slice(-min);
      if (lastReadings.length<min || now-lastReadings.at(-1).ts>Math.max(150,interval*2.1)
        || lastReadings.some((row,i)=>i && row.ts-lastReadings[i-1].ts>Math.max(150,interval*2.2))) continue;
      const values=lastReadings.map(row=>reading(row,key));
      const limit=config.thresholds[setting];
      if (!values.every(value=>direction==='low'?value<=limit:value>=limit)) continue;
      observations.push({id:observationId(kind,key,last.subject,last.ap,last.band),title,level:'Observed threshold',confidence:'Measured',
        evidence:`${label(last,names,dns)}${last.band?' · '+last.band:''} · ${min} samples from ${print(Math.min(...values))} to ${print(Math.max(...values))} (threshold ${print(limit)}).`,action,
        subject:last.subject,kind,key,clientMac,ts:lastReadings.at(-1).ts});
      if (kind==='client' && key==='retry') {
        const clients=affected.get(last.band) ?? new Map();
        clients.set(last.subject,Math.max(clients.get(last.subject) ?? 0,lastReadings.at(-1).ts));
        affected.set(last.band,clients);
      }
    }
    if (last.kind==='probe' && records.slice(-min).length>=min
      && records.slice(-min).every(row=>row.values.success===0)) {
      observations.push({id:observationId('probe','repeated-failures',last.subject,last.ap,last.band),
        title:'Repeated probe failures',level:'Observed threshold',confidence:'Measured',
        evidence:`${last.subject} · ${min} consecutive ${last.meta.method?.toUpperCase()} probe failures.`,
        action:'Compare a wired target and verify whether the device accepts this probe method.',subject:last.subject,kind:'probe',clientMac,ts:last.ts});
    }
  }
  for (const [band,clients] of affected) if (clients.size>=2) observations.unshift({
    id:observationId('client-retries-by-band',band),
    title:'Several clients show elevated retries',level:'Possible contributing factor',confidence:'Moderate',
    ts:Math.max(...clients.values()),
    evidence:`${clients.size} clients on ${band} crossed the retry threshold during the recent window.`,
    action:'Compare channel busy and overlapping activity against the same client RSSI trends.',
  });
  const events=store.eventList(now-900,now,500,subject).filter(event=>!ignored.has(event.subject));
  const movement=Map.groupBy(events.filter(event=>event.type==='roam'),e=>e.subject);
  for (const [mac,list] of movement) if (list.length>=config.thresholds.roam) observations.push({
    id:observationId('roam',mac),
    title:'Frequent AP changes',level:'Observed event',confidence:'Measured',subject:mac,kind:'client',ts:list[0].ts,
    evidence:`${names.get(mac)?.name || mac} moved between access points ${list.length} times in 15 minutes.`,
    action:'Check signal at both access points and look for backhaul or coverage changes at the same times.',
  });
  for (const [types,title,action] of [
    [['disappearance'],'Missing clients','Review the association and probe history for the affected clients.'],
    [['backhaul-gap'],'AiMesh telemetry gap','Check the node’s reachability and the wired or wireless backhaul.'],
    [['radio-reset','driver-disconnect','dfs-log','system-warning'],'Driver or system events','Check the incident timeline for affected interfaces and repeated reason codes.'],
  ]) {
    const relevant=events.filter(event=>types.includes(event.type));
    if (relevant.length) observations.push({id:observationId('events',...types),title,level:'Observed event',confidence:'Measured',
      evidence:`${relevant.length} event${relevant.length===1?'':'s'} in 15 minutes. ${relevant[0].detail}`,action,ts:relevant[0].ts});
  }
  return observations;
}
const comparisons=[
  ['radio','busy','Channel busy',12],['radio','noise','Noise floor',4],['radio','obss','Overlapping BSS airtime',12],
  ['radio','retry','Radio retries per TX frame',.08],['radio','rxError','Radio receive errors per second',.6],
  ['radio','phyError','PHY errors per second',.6],['radio','txFail','Radio failed transmissions per second',.3],
  ['radio','clients','Associated client count',3],['radio','txAirtime','TX airtime',12],
  ['system','cpu','Router CPU',12],['system','memory','Router memory',7],
  ['probe','loss','ICMP loss',8],['probe','latency','Probe latency',15],
  ['gateway','loss','pfSense gateway loss',8],['gateway','latency','pfSense gateway latency',15],
  ['firewallInterface','rxError','pfSense interface RX errors',1],['firewallInterface','txError','pfSense interface TX errors',1],
  ['firewallInterface','rxDrop','pfSense interface RX drops',1],['firewallInterface','txDrop','pfSense interface TX drops',1],
  ['client','rssi','Client RSSI',5],['client','snr','Client estimated SNR',5],
  ['client','txRate','Client TX PHY rate',12],['client','rxRate','Client RX PHY rate',12],
  ['client','rxError','Client decrypt failures per second',.3],
  ['client','retry','Client retries per packet',.1],['client','txFail','Client failed transmissions per second',.3],
  ['client','txMbps','Client TX traffic',.35],['client','rxMbps','Client RX traffic',.35],
  ['mesh','txMbps','AiMesh interface TX',.15],['mesh','rxMbps','AiMesh interface RX',.15],
  ['mesh','clients','AiMesh client count',3],['mesh','rssi','Backhaul RSSI',5],
];
const relevantBand = (incident, row) => !row.band || row.band==='Ethernet'
  || !['2.4 GHz','5 GHz'].includes(incident.band) || row.band===incident.band;
const comparisonsByKind=Map.groupBy(comparisons,([kind])=>kind);

function incidentMeasurements(store,incident,{baselineStart,baselineEnd,begin,end,afterEnd,now}) {
  const groups=new Map();
  for (const row of store.incidentSamples(baselineStart,Math.max(end,afterEnd+1),baselineEnd,incident.id,now)) {
    const measurements=comparisonsByKind.get(row.kind);
    if (!measurements || !relevantBand(incident,row)) continue;
    if (row.kind==='client' && incident.devices.length && !incident.devices.includes(row.subject)) continue;
    const period=row.ts<baselineEnd?0:row.ts<begin?1:row.ts<end?2:3;
    const id=JSON.stringify([row.kind,row.subject,row.ap,row.band]);
    let group=groups.get(id);
    if (!group) {
      const {kind,subject,ap,band}=row;
      group={kind,subject,ap,band,metrics:new Map()};
      groups.set(id,group);
    }
    for (const [,key] of measurements) {
      const value=row.values[key];
      if (!Number.isFinite(value)) continue;
      let periods=group.metrics.get(key);
      if (!periods) {
        periods=Array.from({length:4},()=>({sum:0,n:0}));
        group.metrics.set(key,periods);
      }
      periods[period].sum+=value;
      periods[period].n++;
    }
  }
  const byKind=Map.groupBy(groups.values(),row=>row.kind);
  for (const rows of byKind.values()) {
    rows.sort((a,b)=>{
      for (const key of ['subject','ap','band']) {
        if (a[key]!==b[key]) return a[key]<b[key]?-1:1;
      }
      return 0;
    });
  }
  return byKind;
}
const average=period=>period?.n?period.sum/period.n:undefined;

export function incidentWindows(incident,now=epoch()) {
  const begin=incident.start, end=Math.max(begin+1,(incident.end ?? now)+1);
  const baselineEnd=begin-incident.before_s, baselineStart=baselineEnd-incident.baseline_s;
  const previousStart=begin-incident.before_s, afterEnd=incident.end===null?now:Math.min(now,incident.end+incident.after_s);
  return {begin,end,baselineStart,baselineEnd,previousStart,afterEnd,from:previousStart,to:Math.max(begin+1,afterEnd),now};
}
export function incidentAnalysis(store,incident,now=epoch()) {
  const windows=incidentWindows(incident,now);
  const {begin,end,previousStart,afterEnd}=windows;
  const results=[];
  const labelByAp=new Map([...store.recent('radio'),...store.recent('mesh')].map(r=>[r.ap,r.meta.apName || r.ap]));
  const labels=store.devices();
  const probes=new Map(store.recent('probe').map(r=>[r.subject,r.meta]));
  const readings=incidentMeasurements(store,incident,windows);
  for (const [kind,key,title,floor] of comparisons) {
    for (const row of readings.get(kind) ?? []) {
      const periods=row.metrics.get(key);
      if (!periods?.[2].n) continue;
      const [baseline,before,during,after]=periods.map(average);
      const n=periods[2].n,baselineCount=periods[0].n;
      const change=baseline===undefined?undefined:during-baseline;
      const confidence=n>=10 && baselineCount>=10 ? 'Moderate'
        : n>=3 && baselineCount>=3 ? 'Limited' : 'Insufficient';
      const score=Number.isFinite(change)?Math.abs(change)/floor:0;
      results.push({kind,key,title,subject:row.subject,ap:row.ap,band:row.band,score,confidence,
        label:labels.get(row.subject)?.name || (kind==='radio'?labelByAp.get(row.ap):null) || row.subject,
        before,baseline,during,after,n,baselineCount,change});
    }
  }
  const events=store.eventList(previousStart,afterEnd,600);
  const interesting=events.filter(e=>e.type!=='system-log' && relevantBand(incident,e)
    && (!isDhcpEvent(e) || !incident.devices.length || incident.devices.includes(e.subject)));
  const factors=[];
  const covered=results.filter(r=>r.score>=1 && r.confidence!=='Insufficient');
  const busy=covered.find(r=>r.key==='busy' && r.change>0);
  const retry=covered.find(r=>r.key==='retry' && r.change>0 && (!busy || r.band===busy.band));
  if (busy && retry) factors.push({
    title:'Contention or interference may have contributed',level:'Possible contributing factor',
    confidence:busy.confidence==='Moderate' && retry.confidence==='Moderate'?'Moderate':'Limited',
    evidence:`${busy.band} channel busy rose from ${print(busy.baseline)}% to ${print(busy.during)}% and retries rose on the same band.`,
    action:'Compare other clients on that band and inspect nearby channel activity during another disturbance.',
  });
  const wired=results.filter(r=>r.kind==='probe' && ['loss','latency'].includes(r.key) &&
    r.confidence!=='Insufficient' && probes.get(r.subject)?.group==='wired');
  const wireless=covered.find(r=>r.kind==='probe' && ['loss','latency'].includes(r.key) &&
    r.change>0 && probes.get(r.subject)?.group==='wireless');
  if (wireless && wired.length) factors.push({
    title:wired.some(r=>r.score>=1 && r.change>0)?'Wired and Wi-Fi probes also degraded':'Degradation was concentrated on Wi-Fi probes',
    level:'Statistical comparison',confidence:'Limited',
    evidence:`${wireless.label} changed by ${print(wireless.change)} in its ${wireless.title.toLowerCase()} reading. ${wired.length} wired measurements covered the same comparison.`,
    action:'Check several matched probe windows and the system or upstream link before attributing a cause.',
  });
  const mesh=interesting.find(row=>row.ts>=begin && row.ts<end && ['backhaul-gap','backhaul-reconnect'].includes(row.type));
  if (mesh) factors.push({title:'AiMesh telemetry changed during the incident',level:'Observed event',confidence:'Measured',
    evidence:mesh.detail,action:'Check the node and compare its AP clients against clients on the main router.'});
  const gateway=interesting.find(row=>row.type==='gateway-alarm' && row.ts>=begin && row.ts<end);
  if (gateway) factors.push({title:'pfSense reported a gateway alarm during the incident',
    level:'Observed event',confidence:'Measured',ts:gateway.ts,evidence:gateway.subject+' · '+gateway.detail,
    action:'Compare the gateway measurements with the wired and wireless probes for the same time.'});
  if (!factors.length && covered.length) {
    const change=covered.sort((a,b)=>b.score-a.score)[0];
    factors.push({title:`${change.title} deviated from baseline`,level:'Statistical comparison',confidence:change.confidence,
      evidence:`${change.label} moved from ${print(change.baseline)} to ${print(change.during)} over the sampled periods.`,
      action:'Check whether related metrics and multiple devices show the same pattern across incidents.'});
  }
  return {...windows,results:results.sort((a,b)=>b.score-a.score || b.n-a.n),events:interesting,factors};
}
