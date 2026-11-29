import { createHash } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { macPattern } from './config.js';
import { parseJson } from './metrics.js';

const hostnamePattern=/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i;
const cleanText=(value,max)=>typeof value==='string'?value.replace(/[\x00-\x1f\x7f]/g,' ').trim().slice(0,max):'';
function dhcpName(value) {
  const name=cleanText(value,253).replace(/\.$/,'').toLowerCase();
  return name.split('.').every(part=>hostnamePattern.test(part))?name:'';
}
export function decodeDhcp(output,now) {
  const parsed=parseJson(output);
  const backend=['Kea','ISC DHCP'].includes(parsed?.backend)?parsed.backend:'';
  return Object.fromEntries(['leases','reservations'].map(source=>{
    const result=parsed?.[source];
    if (!backend || !Array.isArray(result?.rows) || result.rows.length>4096) {
      return [source,{issue:backend && cleanText(result?.error,160) || 'No usable DHCP data returned.'}];
    }
    const rows=[];
    for (const row of result.rows) {
      if (!row || !macPattern.test(row.mac ?? '') || (row.ip!=='' && !isIPv4(row.ip))) continue;
      if (source==='leases' && (!row.ip || !Number.isSafeInteger(row.end) || row.end<=now)) continue;
      rows.push({mac:row.mac.toUpperCase(),ip:row.ip,hostname:dhcpName(row.hostname),iface:cleanText(row.iface,80),
        description:cleanText(row.description,200),start:Number.isSafeInteger(row.start)?row.start:0,
        end:Number.isSafeInteger(row.end)?row.end:0});
    }
    return [source,{backend,rows,reader:cleanText(result.reader,160),issue:''}];
  }));
}

export function clientLease(leases,mac,ip) {
  const choices=leases.get(mac) ?? [];
  if (ip) {
    const matching=choices.find(lease=>lease.ip===ip);
    if (matching) return matching;
  }
  return new Set(choices.map(lease=>lease.ip)).size===1?choices[0]:undefined;
}

export function readPfLogTime(line,clock,now) {
  const iso=line.match(/^(?:<\d+>1\s+)?(\d{4}-\d\d-\d\dT\S+)/)?.[1];
  if (iso) return Math.floor(Date.parse(iso)/1000);
  const tz=clock?.match(/^\d+\s+([+-]\d{4})/m)?.[1];
  if (!tz) return NaN;
  const zone=tz.slice(0,3)+':'+tz.slice(3);
  const native=line.match(/^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d+)?\s/);
  if (native) return Math.floor(Date.parse(native[1]+'T'+native[2]+zone)/1000);
  const legacy=line.match(/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)/)?.[1];
  if (!legacy) return NaN;
  const offset=(tz[0]==='-'?-1:1)*(Number(tz.slice(1,3))*3600+Number(tz.slice(3))*60);
  const year=new Date((now+offset)*1000).getUTCFullYear();
  const localTime=y=>Date.parse(legacy+' '+y+' '+zone)/1000;
  return Math.floor(localTime(year)>now+120?localTime(year-1):localTime(year));
}

const dhcpLogTypes={
  DHCPACK:'ack',DHCPNAK:'nak',DHCPDECLINE:'decline',DHCPRELEASE:'release',
  DHCP4_LEASE_ALLOC:'ack',DHCP4_LEASE_REUSE:'ack',
  DHCP4_LEASE_DECLINE:'decline',DHCP4_LEASE_RELEASE:'release',
  DHCP4_PACKET_NAK_0001:'nak',DHCP4_PACKET_NAK_0002:'nak',
  DHCP4_ALLOC_FAIL:'allocation-failed',DHCP4_ALLOC_FAIL_NO_POOLS:'allocation-failed',
};
export const isDhcpEvent=event=>event.type.startsWith('dhcp-');
export function readDhcpEvents(output,clock,now,firewall) {
  const events=[];
  for (const line of output.split('\n')) {
    const message=line.match(/\b(?:dhcpd|kea-dhcp4)(?:\[\d+\])?(?::\s+|\s+\S+\s+\S+\s+\S+\s+)(.+)/i)?.[1];
    if (!message) continue;
    const token=message.match(/\b(DHCPACK|DHCPNAK|DHCPDECLINE|DHCPRELEASE|DHCP4_[A-Z_0-9]+)\b/)?.[1];
    const action=Object.hasOwn(dhcpLogTypes,token)?dhcpLogTypes[token]:'';
    const mac=message.match(/\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b/i)?.[0]?.toUpperCase();
    const ts=readPfLogTime(line,clock,now);
    if (!action || !mac || !Number.isFinite(ts) || ts>now+120 || ts<now-3600) continue;
    const ip=message.match(/(?:^|\s)(?:on|for|of|lease)\s+(\d{1,3}(?:\.\d{1,3}){3})\b/i)?.[1];
    const addr=isIPv4(ip??'')?ip:'';
    const type='dhcp-'+action;
    const id=createHash('sha256').update(JSON.stringify([firewall,ts,type,mac,addr])).digest('hex');
    const summary={ack:'DHCP lease acknowledged',nak:'DHCP request rejected',decline:'DHCP address declined',
      release:'DHCP lease released','allocation-failed':'DHCP lease allocation failed'}[action];
    events.push({id,ts,type,subject:mac,ap:firewall,detail:[summary,mac,addr].filter(Boolean).join(' · ')});
  }
  return events;
}
