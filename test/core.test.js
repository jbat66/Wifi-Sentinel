import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir,mkdtemp,readFile,rm,writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { Store } from '../src/store.js';
import { Collector } from '../src/collector.js';
import { settings } from '../src/config.js';
import { RouterDecoder,radioFields,stationFields,remoteScript } from '../src/router.js';
import { parsePing, pingResult } from '../src/probes.js';
import { checkFirewall, clientAddress, FirewallDecoder, parseArp, pfCommands, readFirewall } from '../src/pfsense.js';
import { sshFailure } from '../src/router.js';
import { clientManufacturer } from '../src/mac-vendor.js';
import { parseLookup } from '../src/dns.js';
import { formatDuration,readTime,timeField } from '../src/time.js';
import { start } from '../src/main.js';
import { epoch } from '../src/metrics.js';
import { incidentAnalysis } from '../src/analysis.js';

function browser(port) {
  const origin=`http://127.0.0.1:${port}`;
  const jar=new Map();
  let csrf='';
  const req=async(path,init={})=>{
    const cookie=[...jar].map(([key,value])=>`${key}=${value}`).join('; ');
    const response=await fetch(origin+path,{redirect:'manual',...init,headers:{Cookie:cookie,...init.headers}});
    for (const header of response.headers.getSetCookie()) {
      const [name,value]=header.split(';')[0].split('=');
      if (value) jar.set(name,value);
      else jar.delete(name);
    }
    return response;
  };
  const page=async path=>{
    const response=await req(path);
    const html=await response.text();
    csrf=html.match(/name="csrf" value="([0-9a-f]+)"/)?.[1] ?? csrf;
    return html;
  };
  const submit=(path,fields,token=csrf,headers={})=>req(path,{method:'POST',headers,body:new URLSearchParams({...fields,csrf:token})});
  return {origin,jar,req,page,submit};
}
const uiPassword='test-password-only';
async function register(client) {
  assert.match(await client.page('/setup'),/Create administrator/);
  const setup=await client.submit('/setup',{username:'owner',password:uiPassword,confirm:uiPassword});
  assert.equal(setup.headers.get('location'),'/login?created=yes');
}
async function logIn(client) {
  assert.match(await client.page('/login'),/Sign in/);
  const login=await client.submit('/login',{username:'owner',password:uiPassword});
  assert.equal(login.headers.get('location'),'/');
  assert.match(login.headers.getSetCookie().find(c=>c.startsWith('sentinel_session=')),/HttpOnly; SameSite=Lax/);
  return client.page('/');
}

function testKey() {
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const text=value=>{
    const bytes=Buffer.from(value),size=Buffer.alloc(4);
    size.writeUInt32BE(bytes.length);
    return Buffer.concat([size,bytes]);
  };
  const x=Buffer.from(publicKey.export({format:'jwk'}).x,'base64url');
  const seed=Buffer.from(privateKey.export({format:'jwk'}).d,'base64url');
  const wire=Buffer.concat([text('ssh-ed25519'),text(x)]);
  const prefix=Buffer.alloc(8);prefix.writeUInt32BE(1,4);
  const body=Buffer.concat([Buffer.alloc(8),text('ssh-ed25519'),text(x),text(Buffer.concat([seed,x])),text('fixture')]);
  const pad=Buffer.from(Array.from({length:8-body.length%8},(_,i)=>i+1));
  const blob=Buffer.concat([Buffer.from('openssh-key-v1\0'),text('none'),text('none'),prefix,text(wire),text(Buffer.concat([body,pad]))]);
  return {private:`-----BEGIN OPENSSH PRIVATE KEY-----\n${blob.toString('base64')}\n-----END OPENSSH PRIVATE KEY-----`,public:`ssh-ed25519 ${wire.toString('base64')}`};
}

const radio=`version: 4
chspec tx inbss obss nocat nopkt doze txop goodtx badtx glitch badplcp knoise idle busy timestamps
40/160 10 5 5 6 1 0 77 4 2 21 4 -90 85 24 6872059
status=1
chanspec=40/160 (0xe932)
  Chanspec: 5GHz channel 50 160MHz (0xe932)
txframe 300 txbyte 300000 txretrans 15 txfail 2
rxframe 200 rxbyte 200000 rxerror 7
txdropped 0 txphyerr 2 txerror 3
rxdropped 0 reset 4
state In-Service Monitoring(ISM) time elapsed 1000ms`;
const testMac='02:00:00:00:00:AA';
const client=`[VER 8] STA ${testMac}:
   in network 722 seconds
   rate of last tx pkt: 258080 kbps - 146250 kbps
   rate of last rx pkt: 195000 kbps
   tx total bytes: 700000
   tx ucast bytes: 30000
   rx ucast bytes: 20000
   tx pkts retries: 1595
   tx total pkts sent: 595
   tx failures: 2
   rx decrypt failures: 3
smoothed rssi: -72
tx nrate
he mcs 10 Nss 1 Tx Exp 3 bw40
rx nrate
he mcs 8 Nss 1 bw40
link bandwidth = 40 MHZ`;

test('parses channel busy, primary channel, width and the correct station counters',()=>{
  const r=radioFields(radio);
  assert.equal(r.values.channel,40);
  assert.equal(r.values.width,160);
  assert.equal(r.values.busy,24);
  assert.equal(r.channelState.idle,85);
  assert.equal(r.counters.reset,4);
  const c=stationFields(client);
  assert.equal(c.values.rssi,-72);
  assert.equal(c.values.txRate,258.08);
  assert.equal(c.counters.txBytes,30000);
  assert.equal(c.counters.retries,1595);
  assert.equal(c.protocol,'HE');
});
test('derives rates and handles reboots without a negative delta',()=>{
  const config=settings();
  const router=new RouterDecoder(config);
  const frame=(boot,record)=>`@BOOT\n${boot}\n@IDENTITY\nRT-BE86U\n3.0.0.6\n102\n39444\n@RADIO wl1\n${record}`;
  const boot='11111111-1111-1111-1111-111111111111';
  const changed=radio.replace('txframe 300 txbyte 300000 txretrans 15','txframe 320 txbyte 400000 txretrans 25');
  assert.equal(router.decode(frame(boot,radio),['radio'],100).samples[0].values.retry,undefined);
  const next=router.decode(frame(boot,changed),['radio'],110).samples[0].values;
  assert.equal(next.txMbps,.08);
  assert.equal(next.retry,.5);
  const reboot=router.decode(frame(boot.replaceAll('1','2'),radio),['radio'],120);
  assert.equal(reboot.samples[0].values.txMbps,undefined);
  assert.ok(reboot.events.some(event=>event.type==='reboot'));
});
test('tracks AiMesh backhaul and attachments from forwarded telemetry',()=>{
  const config=settings({router:{host:'192.168.1.2',bss:['wl0.1']}});
  const ap='02:00:00:00:00:10',mesh='02:00:00:00:00:20';
  const mac='02:00:00:00:00:30';
  const now=1770000000;
  const output=`@CLOCK\n${now} -0700
@BOOT
11111111-1111-1111-1111-111111111111
@IDENTITY
RT-BE86U
3.0.0.6
102
39444
@BSS wl0.1
RC 0
assoclist ${testMac}
@STA wl0.1 ${testMac}
${client}
@NODES
${JSON.stringify([{mac:ap,alias:'Primary',ip:'192.168.1.2'},{mac:mesh,alias:'Node',ip:'192.168.1.3',re_path:1}])}
@ROSTER
${JSON.stringify({[mesh]:{'2G_2':{[mac]:{ts:now-30,ifname:'wl0.2'}}}})}
@MESHETH
192.168.1.3|${mesh}|BH|${now-120}|40000|100000|200|300
192.168.1.3|${mesh}|BH|${now-60}|60000|120000|260|420
@MESHSTA
192.168.1.3|${mesh}|${mac}|2G|-63|65|26|800|20|1|1|500|90|0|wl0.2|${now-45}`;
  const result=new RouterDecoder(config).decode(output,['client','mesh'],now);
  assert.deepEqual(result.issues,{});
  const found=result.samples.find(sample=>sample.subject===mac);
  assert.equal(found.ap,mesh);
  assert.equal(found.values.txRate,65);
  assert.equal(found.meta.lastSeen,now-30);
  assert.equal(result.samples.find(sample=>sample.subject===mesh).values.clients,1);
  assert.equal(result.samples.find(sample=>sample.meta.iface==='BH').values.rxMbps,.016);
});

test('rejects command fragments and restricts live probes to configured LAN addresses',()=>{
  assert.throws(()=>settings({router:{bss:['wl0; reboot']}}));
  assert.throws(()=>settings({probes:[{label:'external',method:'tcp',host:'8.8.8.8',port:80}]}));
  assert.equal(settings({probes:[{label:'gateway',method:'icmp',host:'192.168.1.1'}]}).probes.length,1);
  const command=remoteScript(['radio','client','system','mesh','log'],['wl0.1']);
  assert.match(command,/sqlite3 -readonly/);
  assert.doesNotMatch(command,/\bnvram (set|commit)|\breboot\b|reset_cnts/);
});
test('reads ICMP loss and distinguishes missing measurements',()=>{
  const values=parsePing('time=8 ms\ntime=12 ms\n3 packets transmitted, 2 received, 33.3333% packet loss');
  assert.equal(values.loss,33.3333);
  assert.equal(values.latency,10);
  assert.equal(values.variation,2);
  assert.equal(parsePing('Permission denied'),undefined);
  const restricted=pingResult({code:2},'','ping: socket: Operation not permitted');
  assert.deepEqual(restricted.values,{});
  assert.match(restricted.detail,/ICMP socket.*permission denied/);
  assert.deepEqual(pingResult({code:'EPERM'}),restricted);
  const blocked=pingResult({code:1},'3 packets transmitted, 0 received, 100% packet loss');
  assert.equal(blocked.values.loss,100);
  assert.equal(blocked.detail,'No ICMP replies received');
  const unreachable=pingResult(undefined,'Reply from 192.168.1.2: Destination host unreachable.\nPackets: Sent = 3, Received = 3, Lost = 0 (0% loss)','',true);
  assert.equal(unreachable.values.success,0);
  assert.equal(unreachable.values.loss,100);
  assert.equal(unreachable.detail,'Destination unreachable');
});
test('reads PTR answers without mistaking the DNS server name for the client',()=>{
  assert.equal(parseLookup('Server:  gateway.lan\nAddress:  192.168.1.1\n\n42.1.168.192.in-addr.arpa\tname = Printer.home.arpa.\n'),'printer.home.arpa');
  assert.equal(parseLookup('Server:  gateway.lan\nAddress:  192.168.1.1\n\nName:    printer.lan\nAddress:  192.168.1.42\n'),'printer.lan');
  assert.equal(parseLookup('Server:  gateway.lan\n** server can\'t find 42.1.168.192.in-addr.arpa: NXDOMAIN\n'),'');
});

test('identifies registered vendors and labels locally administered client MACs',()=>{
  assert.equal(clientManufacturer('80:b9:89:c4:01:94'),'Apple, Inc.');
  assert.equal(clientManufacturer('C8:5C:E2:70:00:01'),'SYNERGY SYSTEMS AND SOLUTIONS');
  assert.equal(clientManufacturer('8C:1F:64:AF:A0:01'),'DATA ELECTRONIC DEVICES, INC');
  assert.equal(clientManufacturer('82:B9:89:C4:01:94','ASUS label'),'Locally Created MAC');
  for (const mac of ['2A:A0:8A:DB:1F:3C','9E:4F:4F:26:05:15','12:68:D8:F4:BE:32','16:1D:03:51:F4:B8','46:F3:49:48:D1:3C']) {
    assert.equal(clientManufacturer(mac),'Locally Created MAC');
  }
  assert.equal(clientManufacturer('81:B9:89:C4:01:94'),'');
  assert.equal(clientManufacturer('FF:FF:FF:FF:FF:FF'),'');
  assert.equal(clientManufacturer('not a MAC'),'');
});

test('collects pfSense sections independently and decodes traffic, gateway history and ARP',async()=>{
  const now=1800000000;
  const firewall={host:'10.0.0.1',name:'pfSense'};
  const stamp=new Date((now-15)*1000).toISOString();
  const arp='? (10.0.0.59) at ac:84:c6:b6:c5:59 on igc1 expires in 400 seconds [ethernet]';
  const traffic=(rx,tx)=>'Name Mtu Network Address Ipkts Ierrs Idrop Ibytes Opkts Oerrs Obytes Coll Drop\n'+
    'igc0 1500 <Link#1> 02:00:00:00:00:0A 10 2 1 '+rx+' 11 3 '+tx+' 0 6\n'+
    'igc0 1500 10.0.1.0/24 10.0.1.1 10 - - 99 11 - 80 - -\n'+
    'lo0 16384 <Link#2> 10 0 0 200 10 0 200 0 0';
  const raw={
    clock:now+' -0700',boot:'{ sec = 1799990000, usec = 0 }',uptime:'Up and running',
    load:'vm.loadavg: { 0.60 0.25 0.17 }',traffic:traffic(4000,9000),
    pf:'State Table                         Total             Rate\n  current entries                     715',
    dpinger:'monitor found',gateway:'WAN_DHCP 12000 2200 5\nWAN_FAIL 12000 200 100\nWARMING 0 0 0',
    gatewayLog:stamp+' fw dpinger 42 - - WAN_DHCP 1.2.3.4: Alarm latency 800ms loss 30%',
    arp:arp+'\n? (10.0.0.6) at (incomplete) on igc1',
    dhcp:JSON.stringify({backend:'Kea',leases:{reader:'dhcp4.leases.2 + dhcp4.leases',rows:[
      {mac:'ac:84:c6:b6:c5:59',ip:'10.0.0.59',hostname:'Workshop-Sensor.',end:now+1800,start:now-1800},
      {mac:'AC:84:C6:B6:C5:58',ip:'10.0.0.58',hostname:'old',end:now-1},
    ]},reservations:{error:'The SSH user could not read the pfSense DHCP reservations.'}}),
    dhcpLog:stamp+' fw kea-dhcp4 42 - - DHCP4_LEASE_ALLOC [hwtype=1 ac:84:c6:b6:c5:59], cid=private: lease 10.0.0.59 has been allocated',
    thermal:'dev.cpu.0.temperature: 40.0C\ndev.cpu.1.temperature: 42.0C',
    performance:' procs memory page disks faults cpu\n r b w avm fre flt re pi po fr sr ad in sy cs us sy id\n'+
      ' 0 0 0 1G 600M 0 0 0 0 0 0 0 0 0 0 1 5 94\n 0 0 0 1G 620M 0 0 0 0 0 0 0 0 0 0 7 9 84',
    disk:'/dev/ada0 10G 1G 9G 10% /',
  };
  const transport=async(_target,script)=>{
    for (const [, , command] of Object.values(pfCommands)) assert.ok(script.includes(command));
    return Object.keys(pfCommands).map(key=>'@PFS:'+key+'\n'+(raw[key] ?? 'fixture')+
      '\n@RC:'+(key==='pfInterfaces'?'1':'0')+'\n').join('');
  };
  const groups=['fast','arp','dhcp','detail','capture'];
  const decode=new FirewallDecoder();
  const first=decode.decode(await readFirewall(firewall,groups,undefined,transport),firewall,now);
  const find=(result,kind,subject)=>result.samples.find(row=>row.kind===kind&&row.subject===subject)?.values;
  assert.equal(first.failures.pfInterfaces,'The authorized sudo command failed (exit 1).');
  assert.equal(find(first,'firewall','10.0.0.1').states,715);
  assert.equal(find(first,'firewall','10.0.0.1').uptime,10000);
  assert.equal(find(first,'firewallVitals','10.0.0.1').cpu,16);
  assert.equal(find(first,'firewallVitals','10.0.0.1').memFree,620);
  assert.equal(find(first,'firewallVitals','10.0.0.1').temperature,42);
  assert.equal(find(first,'firewallVitals','10.0.0.1').acpiTemperature,undefined);
  assert.deepEqual(find(first,'gateway','WAN_DHCP'),{latency:12,variation:2.2,loss:5});
  assert.equal(find(first,'gateway','WAN_FAIL').latency,undefined);
  assert.equal(find(first,'gateway','WARMING'),undefined);
  assert.equal(first.events[0].type,'gateway-alarm');
  assert.equal(first.events[0].ts,now-15);
  assert.equal(first.dhcp.leases.rows[0].hostname,'workshop-sensor');
  assert.equal(first.dhcp.leases.reader,'dhcp4.leases.2 + dhcp4.leases');
  assert.equal(first.dhcp.leases.rows.length,1);
  assert.match(first.failures.reservations,/could not read/);
  assert.equal(first.dhcpEvents[0].type,'dhcp-ack');
  assert.equal(first.dhcpEvents[0].subject,'AC:84:C6:B6:C5:59');
  assert.match(first.dhcpEvents[0].detail,/10\.0\.0\.59/);
  assert.doesNotMatch(first.dhcpEvents[0].detail,/private/);
  assert.equal(find(first,'firewallInterface','igc0').txMbps,undefined);
  assert.equal(find(first,'firewallInterface','lo0').txBytes,200);
  raw.traffic=traffic(4000,30009000);
  raw.thermal='dev.cpu.0.freq: 1600\nhw.acpi.thermal.tz0.temperature: 26.9C';
  const second=decode.decode(await readFirewall(firewall,groups,undefined,transport),firewall,now+30);
  assert.equal(find(second,'firewallInterface','igc0').txMbps,8);
  assert.equal(find(second,'firewallVitals','10.0.0.1').acpiTemperature,26.9);
  assert.equal(find(second,'firewallVitals','10.0.0.1').temperature,undefined);
  assert.equal(second.failures.thermal,undefined);
  raw.boot='{ sec = 1800000031, usec = 0 }';
  const reboot=decode.decode(await readFirewall(firewall,groups,undefined,transport),firewall,now+60);
  assert.equal(find(reboot,'firewallInterface','igc0').txMbps,undefined);
  const store=new Store(':memory:');
  try {
    const mac='AC:84:C6:B6:C5:59';
    store.saveFirewallArp(firewall.host,first.arp,now);
    const known=store.firewallArp(firewall.host,now);
    assert.equal(clientAddress({subject:mac,meta:{}},known).ip,'10.0.0.59');
    assert.equal(clientAddress({subject:mac,meta:{ip:'10.0.0.60'}},known).source,'ASUS');
    assert.equal(store.firewallArp(firewall.host,now+151).size,0);
    assert.equal(store.firewallArp('10.0.0.2',now).size,0);
    store.saveFirewallArp(firewall.host,[...parseArp(arp),{mac,ip:'10.0.0.60',iface:'igc2'}],now);
    assert.equal(store.firewallArp(firewall.host,now).size,0);
    store.saveFirewallDhcp(firewall.host,first.dhcp,new Set([mac]),now);
    const dhcp=store.firewallDhcp(firewall.host,now);
    assert.equal(clientAddress({subject:mac,meta:{}},new Map(),dhcp.leases).source,'pfSense DHCP lease');
    assert.equal(store.firewallDhcp(firewall.host,now+601).leases.size,0);
    assert.equal(store.firewallDhcp('10.0.0.2',now).leases.size,0);
  } finally {store.close();}
});

test('reports gateway log permissions and keeps working pfSense checks after a diagnostic session drops',async()=>{
  const target={host:'10.0.0.1'};
  const signal=new AbortController().signal;
  const results=await checkFirewall(target,signal,async(firewall,groups,abort)=>{
    if (groups.includes('capture')) throw new Error(sshFailure('Connection reset by peer',255));
    return readFirewall(firewall,groups,abort,async()=>[
      '@PFS:gatewayLog\ntail: /var/log/gateways.log: Permission denied\n@RC:1',
      '@PFS:arp\n? (10.0.0.2) at ac:84:c6:b6:c5:59 on igc1\n@RC:0',
      '@PFS:disk\n/dev/ada0 10G 1G 9G 10% /\n@RC:0',
    ].join('\n'));
  });
  assert.equal(results.get('gatewayLog').issue,'The SSH user cannot read /var/log/gateways.log.');
  assert.equal(results.get('arp').issue,'');
  assert.equal(results.get('disk').issue,'');
  assert.equal(results.get('processes').issue,'The SSH connection closed before diagnostics finished.');
  assert.equal(sshFailure('Host key verification failed.',255),'SSH host key verification failed');
  assert.equal(sshFailure('No matching host key type found',255),'SSH algorithms offered by the server are incompatible with this client.');
  assert.equal(sshFailure('',126),'The remote diagnostic shell exited with status 126.');
  const allowed=await readFirewall({...target,sudoReads:true},['fast','dhcp'],signal,async(_target,script)=>{
    assert.match(script,/export LC_ALL=C SENTINEL_SUDO_READS=1/);
    assert.match(script,/sudo -n \/usr\/bin\/tail -n 160 \/var\/log\/dhcpd\.log/);
    return '@PFS:dhcpLog\nsudo: a password is required\n@RC:1\n';
  });
  assert.match(allowed.get('dhcpLog').issue,/exact No Password rule: \/usr\/bin\/tail -n 160 \/var\/log\/dhcpd\.log/);
});
test('offset-preserving times handle both occurrences of a daylight saving fold',()=>{
  const earlier=readTime('2026-11-01T01:30:00-06:00');
  const later=readTime('2026-11-01T01:30:00-07:00');
  assert.equal(later-earlier,3600);
  assert.equal(timeField(later,'America/Denver'),'2026-11-01T01:30:00-07:00');
  assert.equal(readTime('2026-11-31T01:30:00-07:00'),undefined);
});

test('formats association age using the largest elapsed-time unit that fits',()=>{
  for (const [seconds,expected] of [[0,'0 sec'],[59,'59 sec'],[60,'1 min'],[90,'1.5 min'],
    [3599,'59.98 min'],[3600,'1 hr'],[5400,'1.5 hr'],[86399,'23.99 hr'],
    [86400,'1 day'],[129600,'1.5 days']]) {
    assert.equal(formatDuration(seconds),expected);
  }
});

test('rolls up weighted metrics and keeps an old incident through raw retention',()=>{
  const config=settings({retention:{raw:1,minute:2,fiveMinute:3,hour:4}});
  const store=new Store(':memory:');
  try {
    const now=1800000000,older=now-160000;
    const row=(ts,busy)=>({ts,kind:'radio',subject:'wl0',ap:'radio',band:'2.4 GHz',values:{busy}});
    store.record([row(older,30),row(older+10,60),row(older+9000,90)]);
    const id=store.report(older,config);
    store.updateIncident(id,{...store.incident(id),end:older+120});
    store.maintain(config,now);
    const raw=store.raw(0,now);
    assert.equal(raw.length,2);
    const rollup=store.db.prepare('SELECT stats FROM rollup WHERE resolution=60 ORDER BY ts LIMIT 1').get();
    assert.deepEqual(JSON.parse(rollup.stats).busy,[90,2,30,60]);
    const stats=store.summary('radio','busy',older,older+10);
    assert.equal(stats[0].n,1);
    store.deleteIncident(id);
    store.maintain(config,now);
    assert.equal(store.raw(0,now).length,0);
  } finally {store.close();}
});

test('history keeps minima and maxima from raw samples and retained rollups',()=>{
  const store=new Store(':memory:');
  const config=settings({retention:{raw:1,minute:2,fiveMinute:3,hour:4}});
  const now=1800000000,from=now-172200;
  const sample=(ts,busy)=>({ts,kind:'radio',subject:'wl0',ap:'main',band:'2.4 GHz',values:{busy}});
  try {
    store.record([sample(from,0),sample(from+10,100),sample(from+20,20),
      sample(now-600,0),sample(now-590,100),sample(now-580,20)]);
    store.maintain(config,now);
    assert.equal(store.raw(from,from+100).length,0);
    const points=store.series('radio','busy',from,now,{band:'2.4 GHz'},config.retention,false,now);
    assert.deepEqual(points.map(({lo,y,hi,n})=>[lo,y,hi,n]),[[0,40,100,3],[0,40,100,3]]);
  } finally {store.close();}
});

test('incident analysis keeps comparison boundaries and excludes overlapping incidents from the baseline',()=>{
  const store=new Store(':memory:');
  const now=epoch(), start=now-600;
  const config={before:100,after:100,baseline:200};
  try {
    const other=store.report(start-205,config);
    store.updateIncident(other,{...store.incident(other),end:start-195});
    const id=store.report(start,config);
    const incident={...store.incident(id),end:start+100};
    store.updateIncident(id,incident);
    store.record([[-301,100],[-300,20],[-200,100],[-101,40],[-100,10],[-1,14],
      [0,50],[100,70],[101,80],[200,90],[201,100]].map(([offset,busy])=>({
      ts:start+offset,kind:'radio',subject:'wl1',band:'5 GHz',values:{busy},
    })));
    const row=incidentAnalysis(store,incident,now).results[0];
    assert.deepEqual([row.baseline,row.before,row.during,row.after,row.n,row.baselineCount],[30,12,60,85,2,2]);
    const open=incidentAnalysis(store,{...incident,end:null},now).results[0];
    assert.equal(open.after,undefined);
  } finally {store.close();}
});

test('authenticated browser reporting, edit, resolution, history, exports, and backup',async()=>{
  await mkdir('local',{recursive:true});
  const dir=await mkdtemp('local/browser-test-');
  const file=join(dir,'test.sqlite');
  const config=settings({database:file});
  config.port=0;
  const app=await start(config);
  const client=browser(app.server.address().port);
  const {req,submit}=client;
  try {
    assert.equal((await req('/')).headers.get('location'),'/setup');
    assert.equal((await req('/healthz')).status,200);
    await register(client);
    app.ctx.store.record([],[{id:'fixture-timestamp',ts:epoch()-1,type:'driver-disconnect',detail:'Test driver event'}]);
    const observedAt=epoch()-1;
    app.ctx.store.status('radio',observedAt);
    app.ctx.store.record(Array.from({length:12},(_,index)=>[60,30,0].map(offset=>({
      ts:observedAt-offset,kind:'system',subject:`observation-fixture-${index}`,values:{cpu:94},
    }))).flat());
    const home=await logIn(client);
    assert.match(home,/Report Network Problem/);
    assert.match(home,/<div class="rail-foot">[\s\S]*<span>v20[^<]+<\/span><\/div>\s*<form action="\/logout"[\s\S]*>Sign out<\/button>[\s\S]*<\/aside>/);
    assert.match(home,/Example incident/);
    assert.match(home,/href="\/probes"/);
    assert.match(home,/<table class="collection-table">[\s\S]*?class="pill good">Current<\/span>/);
    assert.match(home,/href="\/clients\?band=2\.4\+GHz&amp;attached=yes"[^>]*>3 clients<\/a>/);
    assert.match(home,/href="\/clients\?band=5\+GHz&amp;attached=yes"[^>]*>1 client<\/a>/);
    const historyBucket=Math.ceil(7*86400/260);
    const historyPeak=Math.floor((epoch()-2000)/historyBucket)*historyBucket;
    app.ctx.store.record([0,100,20].map((busy,index)=>({
      ts:historyPeak+index,kind:'radio',subject:'wl0',ap:'PEAK-FIXTURE',band:'2.4 GHz',values:{busy},
    })));
    const peakHistory=await client.page('/history?range=7d&kind=radio&metric=busy&ap=PEAK-FIXTURE');
    assert.match(peakHistory,/<line class="chart-range"[^>]*y1="15\.0" y2="190\.0"[^>]*Avg 40% · Low 0% · High 100%/);
    const historyLink=(page,label)=>page.match(new RegExp(`class="button history-arrow" href="([^"]+)" aria-label="${label}"`))
      ?.[1]?.replaceAll('&amp;','&');
    for (const [range,label,step] of [['24h','24 hours',86400],['7d','7 days',604800]]) {
      const filters='kind=radio&metric=busy&subject=wl0&ap=DEMO-MAIN&band=2.4+GHz';
      const latest=await client.page(`/history?range=${range}&${filters}`);
      assert.match(latest,new RegExp(`aria-label="Next ${label}"[^>]* disabled`));
      const earlier=historyLink(latest,`Previous ${label}`);
      assert.ok(earlier);
      const params=new URL(earlier,'http://localhost').searchParams;
      const anchored=Number(params.get('end'));
      assert.ok(Math.abs(epoch()-step-anchored)<10);
      assert.deepEqual([...params.keys()],['range','kind','metric','subject','ap','band','end']);
      for (const [key,value] of new URLSearchParams(filters)) assert.equal(params.get(key),value);
      const paged=await client.page(earlier.split('#')[0]);
      assert.match(paged,new RegExp(`name="end" value="${anchored}"`));
      assert.match(paged,new RegExp(`/storage\\?range=${range}&amp;end=${anchored}`));
      for (const [direction,delta] of [['Previous',-step],['Next',step]]) {
        const arrow=new URL(historyLink(paged,`${direction} ${label}`),'http://localhost');
        assert.equal(Number(arrow.searchParams.get('end')),anchored+delta);
        assert.equal(arrow.searchParams.get('range'),range);
      }
    }
    const now=epoch();
    const custom=new URLSearchParams({range:'custom',from:timeField(now-3600,config.zone),to:timeField(now,config.zone)});
    assert.doesNotMatch(await client.page('/history?'+custom),/history-arrow/);
    assert.doesNotMatch(await client.page('/history?range=24h&kind=events'),/history-arrow/);
    assert.match(home,/<time class="observation-time" datetime="[^"]+Z">/);
    assert.match(home,/<a href="#recent-observations">Needs attention<\/a>/);
    const recent=home.match(/<section[^>]* id="recent-observations"[^>]*><h2>Recent observations<\/h2>([\s\S]*?)<\/section>/)?.[1];
    assert.ok(recent);
    assert.equal([...recent.matchAll(/<article class="observation">/g)].length,10);
    assert.equal((await submit('/incidents/report',{},'wrong')).status,400);
    const created=await submit('/incidents/report',{});
    assert.equal(created.status,303);
    const path=created.headers.get('location'), id=Number(path.split('/').at(-1));
    assert.ok(app.ctx.store.incident(id).start);
    const edited=await submit(path,{start:timeField(epoch()-60,config.zone),end:'',
      band:'Both',severity:'High',description:'<b>Camera outage</b>',device:'02:00:00:00:00:12'});
    assert.equal(edited.status,303);
    app.ctx.store.record([
      {ts:epoch()-1,kind:'radio',subject:'incident-sort-24',ap:'SORT24',band:'2.4 GHz',values:{busy:2},meta:{apName:'Sort Radio A'}},
      {ts:epoch()-1,kind:'radio',subject:'incident-sort-5',ap:'SORT5',band:'5 GHz',values:{busy:10},meta:{apName:'Sort Radio B'}},
    ]);
    const shell=await client.page(path);
    assert.match(shell,/data-incident-analysis="[^"]+view=analysis"/);
    assert.match(shell,/Loading incident analysis/);
    assert.doesNotMatch(shell,/id="baseline-comparison"/);
    const page=await client.page(path+'?view=full');
    assert.match(page,/&lt;b&gt;Camera outage&lt;\/b&gt;/);
    assert.doesNotMatch(page,/<b>Camera outage<\/b>/);
    assert.match(page,/>Channel busy · Sort Radio A<\/td><td>2\.4 GHz<\/td>/);
    const timeline=path+'?kind=client&metric=rssi&subject=02%3A00%3A00%3A00%3A00%3A12';
    const chartOnly=await client.page(timeline+'&view=timeline');
    assert.match(chartOnly,/id="incident-timeline"/);
    assert.doesNotMatch(chartOnly,/id="baseline-comparison"/);
    for (const sort of ['band','during']) {
      for (const dir of ['asc','desc']) {
        const sorted=await client.page(timeline+'&view=analysis&sort='+sort+'&dir='+dir);
        const next=dir==='asc'?'desc':'asc';
        assert.ok(sorted.includes(`aria-sort="${dir==='asc'?'ascending':'descending'}"`));
        assert.ok(sorted.includes(`kind=client&amp;metric=rssi&amp;subject=02%3A00%3A00%3A00%3A00%3A12&amp;sort=${sort}&amp;dir=${next}&amp;view=full#baseline-comparison`));
        const comparison=sorted.split('id="baseline-comparison"')[1];
        const a=comparison.indexOf('Channel busy · Sort Radio A'),b=comparison.indexOf('Channel busy · Sort Radio B');
        assert.ok(a>=0 && b>=0);
        assert.equal(a<b,dir==='asc');
      }
    }
    const filtered=await client.page(path+'?view=analysis&comparisonBand=5+GHz&comparisonMetric=radio.busy');
    const visibleComparison=filtered.split('id="baseline-comparison"')[1].split('<template')[0];
    assert.match(visibleComparison,/<option value="5 GHz" selected/);
    assert.match(visibleComparison,/<option value="radio\.busy" selected/);
    assert.match(visibleComparison,/>Channel busy · Sort Radio B<\/td><td>5 GHz<\/td>/);
    assert.doesNotMatch(visibleComparison,/>Channel busy · Sort Radio A<\/td>/);
    assert.equal((await submit(path+'/resolve',{})).status,303);
    assert.ok(app.ctx.store.incident(id).end);
    assert.equal((await (await req(path+'/export')).json()).incident.id,id);
    const [printer,camera]=['02:00:00:00:00:11','02:00:00:00:00:12'].map(mac=>
      app.ctx.store.latestDevices().find(row=>row.subject===mac));
    app.ctx.store.record([printer,camera].map((row,index)=>({ ...row,ts:epoch(),meta:{...row.meta,vendor:index?'Zebra':'Acme'} })));
    app.ctx.store.saveDns('',[
      {mac:printer.subject,address:printer.meta.ip,hostname:'zebra-printer.lan'},
      {mac:camera.subject,address:camera.meta.ip,hostname:'alpha-camera.lan'},
    ]);
    const roster=await (await req('/clients?sort=hostname&dir=asc')).text();
    assert.match(roster,/aria-sort="ascending"[^>]*><a[^>]+sort=hostname&amp;dir=desc[^>]*>Hostname/);
    const namesIn=(html)=>html.slice(html.indexOf('<tbody>'));
    const on24=await client.page('/clients?band=2.4+GHz&attached=yes');
    assert.match(on24,/<option value="2\.4 GHz" selected>2\.4 GHz/);
    assert.match(on24,/<option value="yes" selected>Recently observed/);
    assert.match(on24,/3 of 4 known devices · 3 recently observed/);
    assert.match(namesIn(on24),/Garage sensor/);
    assert.doesNotMatch(namesIn(on24),/Laptop/);
    assert.match(on24,/band=2\.4\+GHz&amp;attached=yes&amp;sort=hostname/);
    const on5=await client.page('/clients?band=5+GHz&attached=yes');
    assert.match(on5,/1 of 4 known devices · 1 recently observed/);
    assert.match(namesIn(on5),/Laptop/);
    assert.ok(namesIn(roster).indexOf('alpha-camera.lan')<namesIn(roster).indexOf('zebra-printer.lan'));
    const reversed=await client.page('/clients?sort=hostname&dir=desc');
    assert.match(reversed,/aria-sort="descending"/);
    assert.ok(namesIn(reversed).indexOf('zebra-printer.lan')<namesIn(reversed).indexOf('alpha-camera.lan'));
    assert.match(await client.page('/clients?sort=manufacturer&dir=asc&q=printer'),/q=printer[^"\s]*&amp;dir=desc/);
    app.ctx.store.record([
      {ts:epoch()-1,kind:'client',subject:'02:00:00:00:00:A1',values:{rssi:-100,txRate:100,rxRate:20},meta:{name:'Sort test A'}},
      {ts:epoch()-500,kind:'client',subject:'02:00:00:00:00:A2',values:{rssi:-9,txRate:0,rxRate:200},meta:{name:'Sort test B'}},
    ]);
    for (const [sort,first] of [['signal','A'],['tx','B'],['rx','A']]) {
      const sorted=await client.page(`/clients?q=sort+test&sort=${sort}&dir=asc`);
      assert.match(sorted,new RegExp(`aria-sort="ascending"[^>]*><a[^>]+sort=${sort}&amp;dir=desc`));
      assert.equal(namesIn(sorted).match(/>Sort test ([AB])<\/a>/)?.[1],first);
      const reversed=await client.page(`/clients?q=sort+test&sort=${sort}&dir=desc`);
      assert.equal(namesIn(reversed).match(/>Sort test ([AB])<\/a>/)?.[1],first==='A'?'B':'A');
    }
    const offline=await client.page('/clients?q=sort+test&attached=no');
    assert.match(offline,/<option value="no" selected>Not recently observed/);
    assert.match(namesIn(offline),/Sort test B/);
    assert.doesNotMatch(namesIn(offline),/Sort test A/);
    assert.doesNotMatch(namesIn(await client.page('/clients?q=sort+test&attached=yes')),/Sort test B/);
    const appleMac='80:B9:89:C4:01:94';
    app.ctx.store.record([
      {ts:epoch()-1,kind:'client',subject:appleMac,ap:'ap-living',band:'5 GHz',values:{rssi:-79},
        meta:{name:'Signal fixture weak',apName:'Living Room'}},
      {ts:epoch()-1,kind:'client',subject:'80:B9:89:C4:01:95',values:{rssi:-67},
        meta:{name:'Signal fixture good',vendor:'ASUS inventory label'}},
      {ts:epoch()-1,kind:'client',subject:'80:B9:89:C4:01:96',values:{rssi:-71},meta:{name:'Signal fixture fair'}},
      {ts:epoch()-1,kind:'client',subject:'82:B9:89:C4:01:94',values:{},meta:{name:'Signal fixture missing'}},
    ]);
    const signals=await client.page('/clients?q=signal+fixture&sort=signal&dir=asc');
    assert.match(signals,/Signal fixture weak[\s\S]*Apple, Inc\.[\s\S]*signal-weak">-79 dBm<span class="signal-label">, Weak/);
    assert.match(signals,/Signal fixture fair[\s\S]*signal-fair">-71 dBm<span class="signal-label">, Fair/);
    assert.match(signals,/Signal fixture good[\s\S]*ASUS inventory label[\s\S]*signal-good">-67 dBm<span class="signal-label">, Good/);
    assert.match(signals,/Signal fixture missing[\s\S]*Locally Created MAC/);
    assert.equal([...namesIn(signals).matchAll(/class="signal-reading /g)].length,3);
    app.ctx.store.addDevice({mac:appleMac,name:'Named client',type:'',location:'',priority:'',notes:''},true);
    app.ctx.store.record([{ts:epoch()-90,kind:'client',subject:appleMac,ap:'ap-bedroom',band:'2.4 GHz',
      values:{rssi:-64},meta:{apName:'Bedroom'}}]);
    const chartDevice='/clients/80%3AB9%3A89%3AC4%3A01%3A94';
    const signalDetail=await client.page(chartDevice);
    assert.match(signalDetail,/<dt>Manufacturer<\/dt><dd>Apple, Inc\.<\/dd>/);
    assert.match(signalDetail,/Signal<\/span><strong><span class="signal-reading signal-weak">-79 dBm/);
    for (const label of ['Named client · Bedroom · 2.4 GHz','Named client · Living Room · 5 GHz']) {
      assert.ok(signalDetail.includes('</i>'+label+'</span>'));
      assert.ok(signalDetail.includes('data-tip="'+label+' · '));
    }
    const better=signalDetail.match(/<text x="(\d+)" y="(\d+)">Better<\/text>/);
    const worse=signalDetail.match(/<text x="(\d+)" y="(\d+)">Worse<\/text>/);
    const gridEnd=signalDetail.match(/x2="(\d+)"[^>]*class="gridline"/);
    assert.ok(better && worse && gridEnd);
    assert.equal(better[1],worse[1]);
    assert.ok(Number(better[1])>Number(gridEnd[1]));
    assert.ok(Number(better[2])<Number(worse[2]));
    app.ctx.store.record([45,90,5400,129600].map((age,i)=>({
      ts:epoch()-100*(4-i),kind:'client',subject:appleMac,values:{age,txRate:2050+i*37,rxRate:1320+i*13},
    })));
    for (const metric of ['txRate','rxRate']) {
      const page=await client.page(chartDevice+'?metric='+metric);
      assert.doesNotMatch(page,/>Better<\/text>|>Worse<\/text>/);
      const tick=page.match(/<text x="(\d+)" y="[^"]+" text-anchor="end">([\d,.]+ Mbps)<\/text>/);
      assert.ok(tick);
      assert.ok(Number(tick[1])>=tick[2].length*10);
      assert.match(tick[2],/^\d,\d{3}/);
    }
    const ageChart=await client.page(chartDevice+'?metric=age');
    for (const tooltip of ['45 sec','1.5 min','1.5 hr','1.5 days']) {
      assert.ok(ageChart.includes('· '+tooltip+'">'));
    }
    assert.match(ageChart,/text-anchor="end">[^<]* days?<\/text>/);
    const device=roster.match(/href="(\/clients\/[^"]+)">Workshop printer/)[1];
    assert.equal((await req(device)).status,200);
    assert.match(await client.page(device),/<dt>Hostname<\/dt><dd>zebra-printer.lan<\/dd>/);
    assert.match(await client.page(device),/<dt>Manufacturer<\/dt><dd>Locally Created MAC<\/dd>/);
    assert.equal((await submit(device,{name:'Printer QA'})).status,303);
    assert.match(await (await req(device)).text(),/Printer QA/);
    assert.match(await client.page(device),/\/probe">Add probe<\/a>/);
    const probeForm=await client.page(device+'/probe');
    assert.match(probeForm,/name="probe_0_label" value="Printer QA"/);
    assert.match(probeForm,/name="probe_0_host" value="192\.168\.1\.51"/);
    assert.match(probeForm,/name="probe_0_mac" value="02:00:00:00:00:11" readonly/);
    const firewallPath='/settings/pfsense';
    assert.match(await client.page('/settings'),/href="\/settings\/pfsense">Configure pfSense/);
    assert.match(await client.page(firewallPath),/placeholder="10\.0\.0\.1"/);
    const firewallKey=testKey();
    const firewallFields={host:'10.0.0.1',user:'monitor',port:'2222',name:'Firewall test',
      privateKey:firewallKey.private,hostKey:firewallKey.public};
    assert.equal((await submit(firewallPath,{...firewallFields,host:'8.8.8.8'})).status,400);
    assert.equal((await submit(firewallPath,firewallFields)).headers.get('location'),'/settings/pfsense?saved=yes');
    assert.equal(app.ctx.config.firewall.sudoReads,false);
    assert.equal((await submit(firewallPath,{host:'10.0.0.1',user:'monitor',port:'2222',sudoReads:'1'})).headers.get('location'),
      '/settings/pfsense?saved=yes');
    assert.equal(app.ctx.connection.readFirewall().config.sudoReads,true);
    assert.match(await client.page('/'),/<div class="panel-stack">\s*<section[^>]*><h2>Incidents<\/h2>[\s\S]*?<\/section>\s*<section[^>]*><h2>pfSense firewall<\/h2>[\s\S]*?<\/section>\s*<section[^>]*><h2>Clients to check<\/h2>/);
    assert.equal((await readFile(app.ctx.config.firewall.knownHosts,'utf8')).trim(),'[10.0.0.1]:2222 '+firewallKey.public);
    assert.doesNotMatch(JSON.stringify(app.ctx.connection.readFirewall()),/OPENSSH/);
    const savedFirewall=await client.page(firewallPath);
    assert.doesNotMatch(savedFirewall,/BEGIN OPENSSH PRIVATE KEY-----\n/);
    assert.match(savedFirewall,/name="sudoReads" value="1" checked/);
    assert.match(savedFirewall,/\/bin\/cat \/var\/db\/kea\/dhcp4\.leases\.completed/);
    app.ctx.store.saveFirewallArp('10.0.0.1',[{mac:'02:00:00:00:00:A1',ip:'10.0.0.51',iface:'igc1'}],epoch());
    assert.match(await client.page('/clients?q=10.0.0.51'),/Sort test A[\s\S]*10\.0\.0\.51 · pfSense ARP/);
    assert.match(await client.page('/clients/02%3A00%3A00%3A00%3A00%3AA1'),/pfSense ARP/);
    assert.match(await client.page('/clients/02%3A00%3A00%3A00%3A00%3AA1'),
      /No current DHCP lease or reservation matches this MAC address/);
    assert.match(await client.page('/clients/02%3A00%3A00%3A00%3A00%3AA1/probe'),/name="probe_0_host" value="10\.0\.0\.51"/);
    const offlineMac='02:00:00:00:00:A2';
    const checked=epoch();
    app.ctx.store.saveFirewallDhcp('10.0.0.1',{
      leases:{backend:'Kea',rows:[{mac:offlineMac,ip:'10.0.0.52',hostname:'dhcp-sensor',start:checked-120,end:checked+3600}]},
      reservations:{backend:'Kea',rows:[{mac:offlineMac,ip:'10.0.0.53',hostname:'reserved-sensor',iface:'IoT',description:'Storage sensor'}]},
    },new Set([offlineMac]),checked);
    app.ctx.store.record([],[{id:'dhcp-client-fixture',ts:checked-1,type:'dhcp-nak',subject:offlineMac,
      ap:'10.0.0.1',detail:'DHCP request rejected · 10.0.0.52'}]);
    const dhcpClient=await client.page('/clients/02%3A00%3A00%3A00%3A00%3AA2');
    assert.match(dhcpClient,/10\.0\.0\.52 · pfSense DHCP lease/);
    assert.match(dhcpClient,/<dt>Hostname<\/dt><dd>dhcp-sensor<\/dd>/);
    assert.match(dhcpClient,/>Lease expires</);
    assert.match(dhcpClient,/<h2>pfSense DHCP<\/h2>[\s\S]*?<\/section>\s*<section[^>]*><h2>Associated incidents<\/h2>[\s\S]*?<\/section>\s*<section[^>]*><h2>Observations<\/h2>/);
    assert.match(dhcpClient,/10\.0\.0\.53[\s\S]*reserved-sensor[\s\S]*Storage sensor/);
    assert.match(dhcpClient,/DHCP request rejected/);
    assert.match(await client.page('/clients?q=reserved-sensor&attached=no'),/dhcp-sensor/);
    assert.doesNotMatch(await client.page('/clients?q=dhcp-sensor&attached=yes'),/>dhcp-sensor<\/a>/);
    app.ctx.store.record([{ts:checked,kind:'gateway',subject:'WAN_DHCP',ap:'10.0.0.1',values:{latency:12,loss:5}},
      {ts:checked,kind:'firewallVitals',subject:'10.0.0.1',ap:'10.0.0.1',values:{acpiTemperature:26.9}},
      {ts:checked,kind:'firewall',subject:'10.0.0.1',ap:'10.0.0.1',values:{load1:.12,load5:.34,load15:.56}},
      {ts:checked,kind:'firewallDisk',subject:'/empty-mount',ap:'10.0.0.1',values:{used:0}},
      {ts:checked,kind:'firewallDisk',subject:'/used-mount',ap:'10.0.0.1',values:{used:1}}]);
    const firewallPage=await client.page('/pfsense');
    assert.match(firewallPage,/WAN_DHCP[\s\S]*12 ms/);
    assert.match(firewallPage,/CPU load \(1m\)<\/span><strong>0\.12<\/strong><span class="stat-foot">5m 0\.34 · 15m 0\.56/);
    assert.match(firewallPage,/>\/used-mount<\/a><\/td><td>1%/);
    assert.doesNotMatch(firewallPage,/empty-mount/);
    assert.match(firewallPage,/>ACPI temperature<\/span><strong>26\.9 °C</);
    assert.match(firewallPage,/metric=acpiTemperature/);
    assert.match(await client.page('/history?kind=gateway&metric=loss&subject=WAN_DHCP&ap=10.0.0.1'),/WAN_DHCP/);
    assert.equal((await submit('/pfsense/test',{},'invalid')).status,400);
    assert.match(await (await submit('/pfsense/test',{})).text(),/Configure pfSense in live mode/);
    assert.match(await (await req('/history')).text(),/Channel busy/);
    assert.match(await (await req('/download.csv')).text(),/^timestamp_utc/);
    assert.ok((await (await req('/download.json')).json()).length);
    const response=await req('/backup');
    assert.equal(response.status,200);
    const sqlite=Buffer.from(await response.arrayBuffer());
    assert.equal(sqlite.subarray(0,15).toString(),'SQLite format 3');
    await writeFile(join(dir,'copy.sqlite'),sqlite);
    assert.deepEqual(await readFile(join(dir,'copy.sqlite')),sqlite);
    assert.equal((await submit(path+'/delete',{})).status,303);
    assert.equal(app.ctx.store.incident(id),undefined);
    assert.equal((await req('/api/incidents')).status,404);
  } finally {
    await app.stop();
    await rm(dir,{recursive:true,force:true});
  }
});

test('suspending a probe cancels an in-flight check and resume collects again',async()=>{
  const store=new Store(':memory:');
  let requests=0;
  const server=createServer((req,res)=>{
    if (++requests>1) res.end('ok');
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  const target={label:'Fixture',host:'127.0.0.1',method:'http',path:'/',port:server.address().port,enabled:true};
  const collector=new Collector({...settings({mode:'live'}),probes:[target]},store);
  try {
    const request=once(server,'request',{signal:AbortSignal.timeout(2000)});
    const running=collector.runProbes();
    const [,response]=await request;
    const closed=once(response,'close',{signal:AbortSignal.timeout(2000)});
    collector.config.probes=[{...target,suspended:true}];
    collector.refreshProbes();
    await running;
    await closed;
    await collector.runProbes();
    assert.equal(requests,1);
    assert.equal(store.recent('probe').length,0);
    collector.config.probes=[target];
    await collector.runProbes();
    assert.equal(requests,2);
    assert.equal(store.recent('probe')[0].values.success,1);
  } finally {
    await collector.stop();
    server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));
    store.close();
  }
});

test('clean live setup, settings and probes persist, logout invalidates the session',async()=>{
  await mkdir('local',{recursive:true});
  const dir=await mkdtemp('local/settings-test-');
  const file=join(dir,'live.sqlite');
  const options={mode:'live',database:file,secretDir:join(dir,'wifi-sentinel-secrets')};
  const run=async()=>{
    const config=settings(options);
    config.port=0;
    const app=await start(config);
    // This test supplies its own telemetry and collection status after startup.
    await app.ctx.collector.stop();
    return app;
  };
  let app=await run();
  try {
    let client=browser(app.server.address().port);
    assert.equal((await client.req('/settings')).headers.get('location'),'/setup');
    await register(client);
    await client.page('/login');
    assert.equal((await client.submit('/login',{username:'owner',password:'wrong'})).status,401);
    const home=await logIn(client);
    assert.match(home,/Router configuration needed/);
    assert.match(home,/America\/Denver/);
    assert.match(home,/v20\d\d\.\d\d\.\d\d\.\d+/);
    const settingsHtml=await client.page('/settings');
    assert.match(settingsHtml,/data-settings-dialog/);
    assert.doesNotMatch(settingsHtml.split('<dialog')[1],/Sign out/);
    const observationTs=epoch()-1;
    app.ctx.store.status('radio',observationTs);
    app.ctx.store.record([60,30,0].map(offset=>({
      ts:observationTs-offset,kind:'system',subject:'Health fixture',values:{cpu:94},
    })));
    const healthPage=await client.page('/');
    const observation=healthPage.match(/name="observation" value="([a-f0-9]{64})"/)?.[1];
    assert.ok(observation);
    assert.match(healthPage,/>Needs attention<\/a>/);
    const radios=(ts,busy24,busy5)=>app.ctx.store.record([
      {ts,kind:'radio',subject:'wl0',band:'2.4 GHz',values:{busy:busy24}},
      {ts,kind:'radio',subject:'wl1',band:'5 GHz',values:{busy:busy5}},
    ]);
    radios(observationTs-10,75,90);
    const thresholdRadios=await client.page('/');
    assert.match(thresholdRadios,/<article class="radio-tile"><div class="metric-head"><h3>2\.4 GHz/);
    assert.match(thresholdRadios,/<article class="radio-tile radio-busy-elevated"><div class="metric-head"><h3>5 GHz/);
    radios(observationTs,75.1,90.1);
    const busyRadios=await client.page('/');
    assert.match(busyRadios,/<article class="radio-tile radio-busy-elevated"><div class="metric-head"><h3>2\.4 GHz/);
    assert.match(busyRadios,/<article class="radio-tile radio-busy-high"><div class="metric-head"><h3>5 GHz/);
    assert.equal((await client.submit('/observations/visibility',{observation,action:'ignore'},'invalid')).status,400);
    assert.equal((await client.submit('/observations/visibility',{observation,action:'ignore'})).headers.get('location'),'/#recent-observations');
    const quiet=await client.page('/');
    assert.match(quiet,/class="stat good-text"[^>]*><span class="stat-label">Network health<\/span><strong>No sustained alerts/);
    assert.doesNotMatch(quiet,/Sustained router CPU load/);
    assert.match(await client.page('/?show=ignored'),/Sustained router CPU load[\s\S]*value="restore">Restore/);
    assert.equal((await client.submit('/settings',{host:'router.local',routerKey:'not a key'})).status,400);
    const key=testKey();
    const fields={host:'router.local',port:'2222',routerName:'Living Room',routerUser:'admin',routerKey:key.private,hostKey:key.public,dnsServer:'192.168.1.1',
      probe_0_label:'Gateway',probe_0_host:'192.168.1.1',probe_0_group:'wired',probe_0_method:'icmp'};
    assert.equal((await client.submit('/settings',fields,undefined,{Origin:'https://elsewhere.invalid'})).status,400);
    assert.equal((await client.submit('/settings',fields)).headers.get('location'),'/settings?saved=yes');
    assert.equal((await readFile(app.ctx.config.router.knownHosts,'utf8')).trim(),`[router.local]:2222 ${key.public}`);
    assert.doesNotMatch(await client.page('/settings'),/BEGIN OPENSSH PRIVATE KEY-----\n/);
    assert.equal(app.ctx.connection.read().router.host,'router.local');
    assert.doesNotMatch(JSON.stringify(app.ctx.connection.read()),/OPENSSH/);
    const clientMac='02:00:00:00:00:31';
    app.ctx.store.addDevice({mac:clientMac,name:'Workshop sensor',type:'',location:'',priority:'',notes:''});
    const devicePath='/clients/'+encodeURIComponent(clientMac);
    app.ctx.store.record([60,30,0].map(offset=>({
      ts:observationTs-offset,kind:'client',subject:clientMac,ap:'workshop',band:'5 GHz',values:{rssi:-85,retry:1},
    })));
    const deviceAlert=await client.page('/');
    const weakObservation=deviceAlert.match(/Weak client signal<\/a>[\s\S]*?name="observation" value="([a-f0-9]{64})"/)?.[1];
    assert.ok(weakObservation);
    assert.match(deviceAlert,/Client retransmissions are elevated/);
    assert.equal((await client.submit('/observations/visibility',{observation:weakObservation,action:'ignore'})).status,303);
    const ignoredDevice=await client.page(devicePath);
    assert.match(ignoredDevice,/>Ignored<\/span>/);
    assert.match(ignoredDevice,/<button class="ignore-active" name="action" value="restore">Clear ignore state<\/button>/);
    assert.doesNotMatch(ignoredDevice,/Client retransmissions are elevated|Weak client signal/);
    const ignoredOverview=await client.page('/');
    assert.doesNotMatch(ignoredOverview,/Client retransmissions are elevated|Weak client signal|>Needs attention<\/a>/);
    const shown=await client.page('/?show=ignored');
    assert.match(shown,/Client retransmissions are elevated[\s\S]*?name="client" value="02:00:00:00:00:31"/);
    assert.match(shown,/Weak client signal[\s\S]*?value="restore">Restore/);
    const clientAction={client:clientMac,return:'client'};
    assert.equal((await client.submit('/observations/visibility',{...clientAction,action:'restore'})).headers.get('location'),
      devicePath+'#observations');
    const restoredDevice=await client.page(devicePath);
    assert.match(restoredDevice,/Client retransmissions are elevated/);
    assert.match(restoredDevice,/<button name="action" value="ignore">Ignore alerts and observations<\/button>/);
    assert.equal((await client.submit('/observations/visibility',{...clientAction,action:'ignore'})).status,303);
    const add='/clients/02%3A00%3A00%3A00%3A00%3A31/probe';
    assert.match(await client.page(add),/Enter the client’s private IPv4 address/);
    const probe={probe_0_label:'Sensor check',probe_0_host:'192.168.1.31',probe_0_group:'wireless',probe_0_method:'icmp',
      probe_0_mac:'02:00:00:00:00:FF'};
    assert.equal((await client.submit(add,{...probe,probe_0_host:'8.8.8.8'})).status,400);
    assert.equal((await client.submit(add,probe)).headers.get('location'),'/probes?saved=yes');
    assert.equal((await client.submit(add,probe)).status,400);
    assert.equal(app.ctx.connection.read().probes.find(p=>p.label==='Sensor check').mac,clientMac);
    const probeList=await client.page('/probes?saved=yes');
    assert.match(probeList,/Probe added\./);
    assert.match(probeList,/Sensor check/);
    assert.match(probeList,/Gateway/);
    assert.match(probeList,/Disabled/);
    const history='/history?kind=probe&subject=Sensor+check&metric=loss&range=6h';
    const edit='/probes/edit?subject=Sensor+check&metric=loss&range=6h';
    assert.match(probeList,/href="\/history\?kind=probe&amp;subject=Sensor\+check&amp;metric=latency"/);
    assert.match(await client.page(history),/href="\/probes\/edit\?subject=Sensor\+check&amp;metric=loss&amp;range=6h">Edit probe<\/a>/);
    assert.doesNotMatch(await client.page('/history?kind=probe'),/>Edit probe<\/a>/);
    const editForm=await client.page(edit);
    assert.match(editForm,/name="probe_0_label" value="Sensor check"/);
    assert.match(editForm,/name="probe_0_mac" value="02:00:00:00:00:31" maxlength/);
    const ts=epoch();
    app.ctx.store.record([{ts:ts-300,kind:'probe',subject:'Sensor check',values:{latency:12,loss:0}},
      {ts:ts-300,kind:'probe',subject:'Archived check',values:{latency:18}}]);
    app.ctx.store.rollups(ts);
    assert.ok(app.ctx.store.db.prepare("SELECT 1 FROM rollup WHERE subject='Sensor check'").get());
    const editFields={...probe,probe_0_label:'Workshop / temperature',probe_0_host:'192.168.1.32',
      probe_0_method:'http',probe_0_port:'8081',probe_0_path:'/status?brief=1',probe_0_group:'wired',probe_0_mac:clientMac};
    assert.equal((await client.submit(edit,editFields,'invalid')).status,400);
    assert.match(await (await client.submit(edit,{...editFields,probe_0_label:'Gateway'})).text(),/already exists/);
    assert.match(await (await client.submit(edit,{...editFields,probe_0_label:'Archived check'})).text(),/already has probe history/);
    assert.match(await (await client.submit(edit,{...editFields,probe_0_host:'8.8.8.8'})).text(),/private IPv4/);
    const edited=await client.submit(edit,editFields);
    const newHistory=edited.headers.get('location');
    assert.equal(newHistory,'/history?kind=probe&subject=Workshop+%2F+temperature&metric=loss&range=6h&saved=yes');
    const savedPage=await client.page(newHistory);
    assert.match(savedPage,/Probe saved\./);
    assert.match(savedPage,/data-tip="Workshop \/ temperature/);
    for (const table of ['samples','current_samples','rollup']) {
      const stored=app.ctx.store.db.prepare(`SELECT DISTINCT subject FROM ${table} WHERE kind='probe' ORDER BY subject`).all();
      assert.deepEqual(stored.map(row=>row.subject),['Archived check','Workshop / temperature']);
    }
    assert.equal((await client.req(edit)).status,404);
    const temperature='Workshop / temperature';
    assert.match(await client.page('/probes'),/value="Workshop \/ temperature"[\s\S]*?value="suspend">Suspend[\s\S]*?>Delete<\/a>/);
    assert.equal((await client.submit('/probes/suspend',{subject:temperature,action:'suspend'},'invalid')).status,400);
    assert.equal((await client.submit('/probes/suspend',{subject:temperature,action:'suspend'})).headers.get('location'),'/probes');
    assert.match(await client.page('/probes'),/>Suspended<\/span>[\s\S]*?value="resume">Resume/);
    assert.notEqual(app.ctx.auth.admin().password_hash,uiPassword);
    assert.equal((await client.submit('/logout',{})).headers.get('location'),'/login');
    assert.equal((await client.req('/')).headers.get('location'),'/login');
    await app.stop();
    app=await run();
    client=browser(app.server.address().port);
    assert.equal((await client.req('/setup')).headers.get('location'),'/login');
    assert.doesNotMatch(await logIn(client),/Router configuration needed/);
    app.ctx.store.status('radio',epoch());
    assert.match(await client.page('/'),/No sustained alerts/);
    assert.match(await client.page('/?show=ignored'),/Sustained router CPU load[\s\S]*value="restore">Restore/);
    assert.match(await client.page(devicePath),/>Clear ignore state<\/button>/);
    assert.equal((await client.submit('/observations/visibility',{client:clientMac,action:'restore',show:'ignored'})).headers.get('location'),
      '/?show=ignored#recent-observations');
    assert.doesNotMatch(await client.page(devicePath),/>Clear ignore state<\/button>/);
    assert.equal((await client.submit('/observations/visibility',{observation,action:'restore',show:'ignored'})).headers.get('location'),
      '/?show=ignored#recent-observations');
    assert.match(await client.page('/'),/>Needs attention<\/a>/);
    assert.match(await client.page('/settings'),/Gateway/);
    assert.equal(app.ctx.config.probes[0].enabled,false);
    assert.equal(app.ctx.config.router.port,2222);
    assert.equal(app.ctx.config.dnsServer,'192.168.1.1');
    assert.match(await client.page('/probes'),/Workshop \/ temperature/);
    assert.equal(app.ctx.config.probes[1].suspended,true);
    assert.equal((await client.submit('/probes/suspend',{subject:temperature,action:'resume'})).status,303);
    assert.equal(app.ctx.config.probes.length,2);
    assert.deepEqual(app.ctx.config.probes[1],{label:'Workshop / temperature',host:'192.168.1.32',
      method:'http',port:8081,path:'/status?brief=1',group:'wired',mac:clientMac,enabled:false});
    app.ctx.config.probes[0].enabled=true;
    app.ctx.store.record([{ts:epoch(),kind:'probe',subject:'Gateway',values:{},
      meta:{host:'192.168.1.1',method:'icmp',group:'wired',detail:'Container could not open an ICMP socket (permission denied)'}}]);
    const results=await client.page('/');
    assert.match(results,/Active probes/);
    assert.match(results,/Gateway/);
    assert.match(results,/Unavailable/);
    assert.match(results,/ICMP socket \(permission denied\)/);
    assert.match(await client.page('/settings'),/ICMP socket \(permission denied\)/);
    assert.match(await client.page('/probes'),/href="\/probes\/add">Add probe<\/a>/);
    assert.match(await client.page('/probes/add'),/>Save probe<\/button>/);
    const newProbe={probe_0_label:'Standalone',probe_0_host:'192.168.1.55',probe_0_method:'icmp',
      probe_0_group:'wired',probe_0_enabled:'1',probe_0_mac:clientMac};
    assert.equal((await client.submit('/probes/add',newProbe)).headers.get('location'),'/probes?saved=yes');
    app.ctx.store.record([60,30,0].map(offset=>({ts:epoch()-1-offset,kind:'probe',subject:'Standalone',
      values:{success:0,loss:100},meta:{host:'192.168.1.55',method:'icmp'}})));
    const failingProbes=await client.page('/');
    assert.match(failingProbes,/Repeated probe failures/);
    assert.match(failingProbes,/Probes needing attention<\/span><strong>2<\/strong>/);
    await client.submit('/observations/visibility',{...clientAction,action:'ignore'});
    const mutedProbe=await client.page('/');
    assert.doesNotMatch(mutedProbe,/Repeated probe failures|ICMP packet loss/);
    assert.match(mutedProbe,/Probes needing attention<\/span><strong>1<\/strong>/);
    assert.match(await client.page('/?show=ignored'),/Repeated probe failures<\/a>[\s\S]*?name="client" value="02:00:00:00:00:31"/);
    assert.equal(app.ctx.config.probes.find(probe=>probe.label==='Standalone').suspended,undefined);
    await client.submit('/observations/visibility',{...clientAction,action:'restore'});
    assert.match(await client.page('/'),/Repeated probe failures/);
    await client.submit('/probes/suspend',{subject:'Standalone',action:'suspend'});
    assert.doesNotMatch(await client.page('/'),/Repeated probe failures|ICMP packet loss/);
    assert.match(await client.page('/probes'),/Standalone[\s\S]*?>Suspended<\/span>/);
    assert.equal(app.ctx.config.probes.find(probe=>probe.label==='Standalone').enabled,true);
    assert.match(await client.page('/probes'),/href="\/probes\/delete\?subject=Standalone"/);
    assert.match(await client.page('/probes/edit?subject=Standalone'),/>Delete probe<\/a>/);
    const deleteUrl='/probes/delete?subject=Workshop+%2F+temperature';
    assert.match(await client.page(deleteUrl),/Existing probe history is kept/);
    assert.equal((await client.submit(deleteUrl,{},'invalid')).status,400);
    assert.equal((await client.submit(deleteUrl,{})).headers.get('location'),'/probes?deleted=yes');
    assert.doesNotMatch(await client.page('/probes?deleted=yes'),/Workshop \/ temperature/);
    assert.ok(app.ctx.store.recent('probe',0,'Workshop / temperature').length);
    assert.deepEqual(app.ctx.connection.read().probes.map(p=>p.label),['Gateway','Standalone']);
  } finally {
    await app.stop();
    await rm(dir,{recursive:true,force:true});
  }
});
