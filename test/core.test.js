import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir,mkdtemp,readFile,rm,writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Store } from '../src/store.js';
import { settings } from '../src/config.js';
import { RouterDecoder,radioFields,stationFields,remoteScript } from '../src/router.js';
import { parsePing } from '../src/probes.js';
import { readTime,timeField } from '../src/time.js';
import { start } from '../src/main.js';
import { epoch } from '../src/metrics.js';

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
});
test('offset-preserving times handle both occurrences of a daylight saving fold',()=>{
  const earlier=readTime('2026-11-01T01:30:00-06:00');
  const later=readTime('2026-11-01T01:30:00-07:00');
  assert.equal(later-earlier,3600);
  assert.equal(timeField(later,'America/Denver'),'2026-11-01T01:30:00-07:00');
  assert.equal(readTime('2026-11-31T01:30:00-07:00'),undefined);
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

test('authenticated browser reporting, edit, resolution, history, exports, and backup',async()=>{
  await mkdir('local',{recursive:true});
  const dir=await mkdtemp('local/browser-test-');
  const file=join(dir,'test.sqlite');
  const password='test-password-only';
  const auth='Basic '+Buffer.from('sentinel:'+password).toString('base64');
  const config=settings({database:file});
  config.password=password;
  config.port=0;
  const app=await start(config);
  const base=`http://127.0.0.1:${app.server.address().port}`;
  const req=(path,init={})=>fetch(base+path,{redirect:'manual',...init,headers:{Authorization:auth,...init.headers}});
  const submit=(path,params,csrf=app.ctx.csrf)=>req(path,{method:'POST',body:new URLSearchParams({...params,csrf})});
  try {
    assert.equal((await fetch(base+'/')).status,401);
    assert.equal((await fetch(base+'/healthz')).status,200);
    const home=await (await req('/')).text();
    assert.match(home,/Report Network Problem/);
    assert.match(home,/Example incident/);
    assert.equal((await submit('/incidents/report',{},'wrong')).status,400);
    const created=await submit('/incidents/report',{});
    assert.equal(created.status,303);
    const path=created.headers.get('location'), id=Number(path.split('/').at(-1));
    assert.ok(app.ctx.store.incident(id).start);
    const edited=await submit(path,{start:timeField(epoch()-60,config.zone),end:'',
      band:'2.4 GHz',severity:'High',description:'<b>Camera outage</b>',device:'02:00:00:00:00:12'});
    assert.equal(edited.status,303);
    const page=await (await req(path)).text();
    assert.match(page,/&lt;b&gt;Camera outage&lt;\/b&gt;/);
    assert.doesNotMatch(page,/<b>Camera outage<\/b>/);
    assert.equal((await submit(path+'/resolve',{})).status,303);
    assert.ok(app.ctx.store.incident(id).end);
    assert.equal((await (await req(path+'/export')).json()).incident.id,id);
    const roster=await (await req('/clients')).text();
    const device=roster.match(/href="(\/clients\/[^"]+)">Workshop printer/)[1];
    assert.equal((await req(device)).status,200);
    assert.equal((await submit(device,{name:'Printer QA'})).status,303);
    assert.match(await (await req(device)).text(),/Printer QA/);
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
