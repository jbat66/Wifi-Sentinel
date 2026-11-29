import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { lanAddress, macPattern } from './config.js';
import { ssh } from './router.js';
import { clientLease, decodeDhcp, readDhcpEvents, readPfLogTime } from './dhcp.js';

const dhcpScript=readFileSync(new URL('./pfsense-dhcp.php',import.meta.url),'utf8').replace(/\r\n/g,'\n');
const gatewayTail='/usr/bin/tail -n 100 /var/log/gateways.log';
const dhcpTail='/usr/bin/tail -n 160 /var/log/dhcpd.log';
const logCommands={gatewayLog:gatewayTail,dhcpLog:dhcpTail};
const logRead=command=>'if [ "$SENTINEL_SUDO_READS" = 1 ]; then '+command+
  ' 2>/dev/null || sudo -n '+command+'; else '+command+'; fi';
export const pfSudoReadCommands=[gatewayTail,dhcpTail,
  ...['','.1','.2','.completed'].map(suffix=>'/bin/cat /var/db/kea/dhcp4.leases'+suffix),
];
export const pfIntervals={fast:30000,arp:60000,dhcp:60000,detail:180000};
export const pfCommands={
  clock:['fast','Firewall clock',"date '+%s %z'"],
  boot:['fast','Boot time','sysctl -n kern.boottime'],
  uptime:['fast','System uptime','uptime'],
  load:['fast','CPU load','sysctl vm.loadavg'],
  traffic:['fast','Interface traffic and errors','netstat -ibdn'],
  pf:['fast','Firewall statistics','sudo -n /sbin/pfctl -si'],
  dpinger:['fast','Gateway monitoring processes',"ps auxww | grep '[d]pinger'"],
  gateway:['fast','Gateway measurements',[
    'count=0; ok=1',
    'for socket in /var/run/dpinger_*.sock; do',
    '  [ -S "$socket" ] || continue',
    '  [ "$count" -lt 6 ] || break',
    '  count=$((count + 1))',
    '  if data=$(nc -d -w 1 -U "$socket") && [ -n "$data" ]; then',
    '    printf "%s\\n" "$data"; ok=0',
    '  fi',
    'done',
    'exit "$ok"',
  ].join('\n')],
  gatewayLog:['fast','Gateway alarm log',logRead(gatewayTail)],
  arp:['arp','ARP table','arp -an'],
  dhcp:['dhcp','DHCP client data',"/usr/local/bin/php <<'SENTINEL_DHCP_PHP'\n"+dhcpScript.trimEnd()+'\nSENTINEL_DHCP_PHP'],
  dhcpLog:['dhcp','DHCP event log',logRead(dhcpTail)],
  thermal:['detail','Temperature sensors',[
    'status=1',
    'if sysctl dev.cpu; then status=0; fi',
    'if sysctl hw.acpi.thermal; then status=0; fi',
    'exit "$status"',
  ].join('\n')],
  memory:['detail','Memory statistics','vmstat -s'],
  performance:['detail','System performance','vmstat 1 2'],
  interface:['detail','Network interfaces','ifconfig -a'],
  buffers:['detail','Network buffer statistics','netstat -m'],
  disk:['detail','Disk utilization','df -h'],
  tcp:['capture','TCP statistics','netstat -s -p tcp'],
  udp:['capture','UDP statistics','netstat -s -p udp'],
  routes:['capture','Routing table','netstat -rn'],
  processes:['capture','Process utilization','top -b -d 1'],
  pfInterfaces:['capture','Firewall interface statistics','sudo -n /sbin/pfctl -vvsI'],
  timeouts:['capture','Firewall state timeouts','sudo -n /sbin/pfctl -st'],
};

export async function readFirewall(firewall,groups,signal,transport=ssh) {
  const selected=Object.entries(pfCommands).filter(([key,[group]])=>groups.includes(group) || (key==='clock' && groups.includes('dhcp')));
  const script=['export LC_ALL=C SENTINEL_SUDO_READS='+(firewall.sudoReads?'1':'0'),...selected.map(([key,[,,command]])=>
    "printf '@PFS:" + key + "\\n'\n(\n" + command + "\n) 2>&1\nprintf '\\n@RC:%s\\n' \"$?\""),
    'exit 0',''].join('\n');
  const output=await transport(firewall,script,signal);
  const blocks=new Map(output.split(/^@PFS:/m).slice(1).map(block=>{
    const eol=block.indexOf('\n');
    return [block.slice(0,eol),block.slice(eol+1)];
  }));
  const results=new Map();
  for (const [key,[,,command]] of selected) {
    const block=blocks.get(key) ?? '';
    const frame=/^([\s\S]*?)\n@RC:(\d+)$/m.exec(block);
    const value=frame?.[1]?.trim() ?? '';
    let issue='';
    if (!frame) issue='No status returned.';
    else if (frame[2]!=='0') {
      if (key==='dpinger') issue='No gateway monitor process found.';
      else if (key==='gateway') issue='No readable gateway status returned.';
      else if (logCommands[key] && firewall.sudoReads && /\bsudo:/i.test(value)) {
        issue='The sudo read was rejected. Verify this exact No Password rule: '+logCommands[key];
      }
      else if (key==='dhcpLog' && /permission denied|operation not permitted/i.test(value)) {
        issue='The SSH user cannot read /var/log/dhcpd.log.';
      } else if (key==='dhcpLog' && /no such file/i.test(value)) {
        issue='/var/log/dhcpd.log was not found on pfSense.';
      }
      else if (key==='gatewayLog' && /permission denied|operation not permitted/i.test(value)) {
        issue='The SSH user cannot read /var/log/gateways.log.';
      } else if (key==='gatewayLog' && /no such file|cannot open.*not found/i.test(value)) {
        issue='/var/log/gateways.log was not found on pfSense.';
      }
      else issue=(command.startsWith('sudo -n ') ? 'The authorized sudo command failed' : 'The command failed')+' (exit '+frame[2]+').';
    }
    results.set(key,{value,issue});
  }
  return results;
}

export async function checkFirewall(firewall,signal,reader=readFirewall) {
  const results=new Map();
  const batches=[['fast','arp'],['dhcp'],['detail'],['capture']];
  for (const groups of batches) {
    if (signal.aborted) throw new Error('The pfSense connection changed during the check.');
    try {
      for (const [key,result] of await reader(firewall,groups,signal)) {
        if (key==='clock' && results.has(key) && result.issue) continue;
        results.set(key,result);
      }
    } catch(error) {
      if (signal.aborted) throw new Error('The pfSense connection changed during the check.');
      if (!results.size && /^SSH (host key verification failed|authentication was rejected|algorithms offered)/.test(error.message)) throw error;
      for (const [key,[group]] of Object.entries(pfCommands)) {
        if (groups.includes(group)) results.set(key,{value:'',issue:error.message});
      }
    }
  }
  return results;
}

export function parseArp(output) {
  const entries=[];
  for (const line of output.split('\n')) {
    const match=line.match(/\(([^)]+)\)\s+at\s+(\S+)\s+on\s+(\S+)/);
    if (!match || !lanAddress(match[1]) || !macPattern.test(match[2]) || /\b(expired|published|proxy)\b/i.test(line)) continue;
    entries.push({ip:match[1],mac:match[2].toUpperCase(),iface:match[3]});
  }
  return entries;
}

export function clientAddress(row,arp,leases=new Map()) {
  const ip=row?.meta.ip?.trim();
  if (lanAddress(ip)) return {ip,source:'ASUS'};
  const neighbor=arp.get(row?.subject);
  if (neighbor) return neighbor;
  const lease=clientLease(leases,row?.subject);
  return lease?{ip:lease.ip,source:'pfSense DHCP lease',checked:lease.checked}:{ip,source:ip?'ASUS':''};
}

const count=(output,pattern)=>{
  const value=output.match(pattern)?.[1];
  return value===undefined?undefined:Number(value.replaceAll(',',''));
};
function interfaceCounters(output) {
  let header=[];
  const interfaces=new Map();
  for (const line of output.split('\n')) {
    const columns=line.trim().split(/\s+/);
    if (columns[0]==='Name') {header=columns;continue;}
    if (!header.length || !columns[2]?.startsWith('<Link#')) continue;
    const iface=columns[0].replace(/\*$/,'');
    const read=key=>{
      const position=header.indexOf(key);
      const value=position<0?undefined:columns[position+columns.length-header.length];
      return /^\d+$/.test(value ?? '') ? Number(value) : undefined;
    };
    interfaces.set(iface,{rxBytes:read('Ibytes'),txBytes:read('Obytes'),rxError:read('Ierrs'),
      txError:read('Oerrs'),rxDrop:read('Idrop'),txDrop:read('Drop')});
  }
  return interfaces;
}

function gatewayEvents(output,clock,now,source) {
  const events=[];
  for (const line of output.split('\n')) {
    const event=line.match(/\bdpinger(?:\[\d+\])?(?::\s+|\s+\S+\s+\S+\s+\S+\s+)(\S+)\s+\S+:\s+(Alarm|Clear)\b(.*)/i);
    if (!event) continue;
    const ts=readPfLogTime(line,clock,now);
    if (!Number.isFinite(ts) || ts>now+120 || ts<now-3600) continue;
    const type=event[2].toLowerCase()==='alarm'?'gateway-alarm':'gateway-recovery';
    const id=createHash('sha256').update(JSON.stringify([source,ts,type,event[1],event[3]])).digest('hex');
    events.push({id,ts,type,subject:event[1],ap:source,detail:event[2]+event[3]});
  }
  return events;
}

export class FirewallDecoder {
  constructor() {
    this.interfaces=new Map();
  }
  decode(results,firewall,ts) {
    const value=key=>results.get(key)?.issue?'':results.get(key)?.value ?? '';
    const failures={};
    for (const [key,entry] of results) if (entry.issue) failures[key]=entry.issue;
    const samples=[];
    const add=(kind,subject,values,meta={})=>{
      if (Object.values(values).some(Number.isFinite)) samples.push({ts,kind,subject,values,meta,ap:firewall.host});
    };
    const boot=count(value('boot'),/\bsec\s*=\s*(\d+)/);
    const wall=count(value('clock'),/^(\d+)\s/);
    const load=value('load').match(/\{\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s*\}/)?.slice(1).map(Number) ?? [];
    const stats=value('pf');
    const stateCount=count(stats,/^\s*current entries\s+([\d,]+)\s*$/im);
    const traffic=interfaceCounters(value('traffic'));
    const thermal=value('thermal');
    const temperatures=[...thermal.matchAll(/^dev\.cpu\.\d+\.temperature:[ \t]*(-?\d+(?:\.\d+)?)C[ \t]*$/gm)].map(m=>Number(m[1]));
    const acpiTemperatures=[...thermal.matchAll(/^hw\.acpi\.thermal\.tz\d+\.temperature:[ \t]*(-?\d+(?:\.\d+)?)C[ \t]*$/gm)]
      .map(m=>Number(m[1]));
    const vmLines=value('performance').trim().split('\n');
    const vmHeader=vmLines.find(line=>/\bus\s+sy\s+id\b/.test(line))?.trim().split(/\s+/);
    const vm=vmLines.filter(line=>/^\s*\d+\s+\d+\s+\d+\s/.test(line));
    const vmLast=vm.length>=2?vm.at(-1).trim().split(/\s+/):[];
    const free=vmLast[vmHeader?.indexOf('fre')];
    const freeMemory=free?.match(/^(\d+(?:\.\d+)?)([KMG]?)$/i);
    const idle=Number(vmLast[vmHeader?.indexOf('id')]);
    const buffers=value('buffers');
    add('firewall',firewall.host,{
      uptime:Number.isFinite(wall-boot)&&wall>=boot?wall-boot:undefined,load1:load[0],load5:load[1],load15:load[2],states:stateCount,
    },{name:firewall.name});
    add('firewallVitals',firewall.host,{
      temperature:temperatures.length?Math.max(...temperatures):undefined,
      acpiTemperature:acpiTemperatures.length?Math.max(...acpiTemperatures):undefined,
      cpu:Number.isFinite(idle)&&idle>=0&&idle<=100?100-idle:undefined,
      memFree:freeMemory?Number(freeMemory[1])*({'':1/1024,K:1/1024,M:1,G:1024}[freeMemory[2].toUpperCase()]):undefined,
      swapIns:count(value('memory'),/^\s*([\d,]+)\s+swap pager pageins\b/im),
      mbufsInUse:count(buffers,/^\s*([\d,]+)\/[\d,]+\/[\d,]+\s+mbufs in use/im),
      mbufMemory:count(buffers,/^\s*([\d,]+)K\/[\d,]+K\/[\d,]+K\s+bytes allocated to network/im),
    },{name:firewall.name});
    const linkStates=new Map([...value('interface').matchAll(/^([\w.-]+): flags=.*(?:\r?\n[ \t].*)*/gm)]
      .map(m=>[m[1],m[0].match(/^\s*status:\s*(.+)$/m)?.[1]?.trim()]));
    for (const [iface,counters] of traffic) {
      const prev=this.interfaces.get(iface);
      const elapsed=ts-(prev?.ts ?? ts);
      const delta=key=>boot!==undefined && boot===prev?.boot && elapsed>0 && elapsed<=120
        && Number.isFinite(counters[key]-prev.counters[key]) && counters[key]>=prev.counters[key]
        ? (counters[key]-prev.counters[key])/elapsed:undefined;
      const mbps=key=>delta(key)===undefined?undefined:delta(key)*8/1e6;
      add('firewallInterface',iface,{txMbps:mbps('txBytes'),rxMbps:mbps('rxBytes'),txError:delta('txError'),
        rxError:delta('rxError'),txDrop:delta('txDrop'),rxDrop:delta('rxDrop'),
        txBytes:counters.txBytes,rxBytes:counters.rxBytes});
      this.interfaces.set(iface,{ts,boot,counters});
    }
    for (const [iface,status] of linkStates) {
      if (status==='active' || status==='no carrier') add('firewallLink',iface,{up:Number(status==='active')});
    }
    for (const line of value('disk').split('\n')) {
      const match=line.match(/^\S+\s+\S+\s+\S+\s+\S+\s+(\d+)%\s+(.+)$/);
      if (match) add('firewallDisk',match[2],{used:Number(match[1])});
    }
    let gateways=0;
    for (const line of value('gateway').split('\n')) {
      const m=line.match(/^(\S+)\s+(\d+)\s+(\d+)\s+(\d+(?:\.\d+)?)\s*$/);
      if (!m) continue;
      const [,name,latency,variation,loss]=m;
      if ((+latency===0 && +variation===0 && +loss===0) || +loss>100) continue;
      add('gateway',name,{latency:+loss===100?undefined:+latency/1000,variation:+loss===100?undefined:+variation/1000,loss:+loss});
      gateways++;
    }
    if (results.has('gateway') && !failures.gateway && !gateways) failures.gateway='Gateway monitors are still gathering measurements.';
    for (const [key,valid] of Object.entries({boot:Number.isFinite(boot),load:Number.isFinite(load[0]),
      thermal:temperatures.length>0 || acpiTemperatures.length>0,
      traffic:traffic.size>0,pf:Number.isFinite(stateCount),performance:Number.isFinite(idle)})) {
      if (results.has(key) && !failures[key] && !valid) failures[key]='The response did not contain recognizable measurements.';
    }
    const dhcp=results.has('dhcp')&&!failures.dhcp?decodeDhcp(value('dhcp'),ts):undefined;
    if (dhcp) {
      for (const [source,result] of Object.entries(dhcp)) if (result.issue) failures[source]=result.issue;
      delete failures.dhcp;
    }
    const events=gatewayEvents(value('gatewayLog'),value('clock'),wall ?? ts,firewall.host);
    return {samples,events,dhcp,dhcpEvents:readDhcpEvents(value('dhcpLog'),value('clock'),wall ?? ts,firewall.host),
      arp:results.has('arp')&&!failures.arp?parseArp(value('arp')):undefined,failures};
  }
}
