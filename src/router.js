import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { epoch, validSignal, parseJson } from './metrics.js';
import { macPattern } from './config.js';

const radioBands = {wl0:'2.4 GHz',wl1:'5 GHz'};
const diagBand = band => ({'2G':'2.4 GHz','5G':'5 GHz'})[band] ?? '';
const matches = (text, regexp) => {
  const found = text.match(regexp);
  return found ? Number(found[1]) : undefined;
};
const sha = text => createHash('sha256').update(text).digest('hex').slice(0,32);
const metricKeys = {txframe:'txFrames',txbyte:'txBytes',rxbyte:'rxBytes',txretrans:'retries',
  txerror:'txError',rxerror:'rxError',txfail:'txFail',txdropped:'txDrop',rxdropped:'rxDrop',txphyerr:'phyError',reset:'reset'};
const sql = (file, query) => `sqlite3 -readonly -cmd ".timeout 800" -separator "|" /tmp/.diag/${file}.db "${query}" 2>/dev/null`;
const thisBoot = "cat /proc/sys/kernel/random/boot_id 2>/dev/null";
const q = (kind, command) => `printf '@${kind}\\n'\n${command}\n`;
const nodeQuery = `grep '^{"role":' /tmp/cfgmnt_log.txt 2>/dev/null | tail -n 1 | jq -c '.client_list | map({mac,alias,ip,model_name,re_path})' 2>/dev/null`;
const wifiQuery = sql('wifi_detect', `SELECT node_ip,node_mac,ifname,band,data_time,noise,tx_diff,rx_diff,tx_byte,rx_byte FROM DATA_INFO WHERE data_id>(SELECT max(data_id)-130 FROM DATA_INFO) ORDER BY data_id`);
const ethQuery = sql('eth_detect', `SELECT node_ip,node_mac,type,data_time,tx_diff,rx_diff,tx_byte,rx_byte FROM DATA_INFO WHERE data_id>(SELECT max(data_id)-45 FROM DATA_INFO) ORDER BY data_id`);
const stationQuery = sql('stainfo', `SELECT node_ip,node_mac,sta_mac,sta_band,sta_rssi,sta_tx,sta_rx,conn_time,bw,tx_nss,rx_nss,txtps,txpr,txpre,conn_if,data_time FROM DATA_INFO WHERE data_id>(SELECT max(data_id)-450 FROM DATA_INFO) AND node_type='R' ORDER BY data_id`);
const rosterQuery = "jq -c . /tmp/allwclientlist.json 2>/dev/null";
const clientNamesQuery = "jq -c 'with_entries(select(.value|type==\"object\") | .value |= {nickName,name,ip,vendor})' /tmp/nmp_cache.js 2>/dev/null";
const clientsQuery = "jq -c . /tmp/clientlist.json 2>/dev/null";

export function remoteScript(groups, bss) {
  const script = [q('CLOCK', "date '+%s %z'"), q('BOOT', thisBoot), q('IDENTITY', "nvram get productid; nvram get firmver; nvram get buildno; nvram get extendno")];
  script.push("case \"$(nvram get productid)\" in RT-BE86U) ;; *) exit 0;; esac");
  if (groups.includes('radio')) {
    script.push(`for i in wl0 wl1; do
      printf '@RADIO %s\\n' "$i"
      wl -i "$i" chanim_stats
      printf 'status='; wl -i "$i" isup
      printf 'chanspec='; wl -i "$i" chanspec
      wl -i "$i" status | grep 'Chanspec:'
      wl -i "$i" counters
      wl -i "$i" dfs_status
    done`);
  }
  if (groups.includes('system')) {
    script.push(q('SYSTEM', `head -n 1 /proc/stat
      grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
      printf 'LOAD '; cat /proc/loadavg
      printf 'UPTIME '; cat /proc/uptime
      printf 'THERMAL '; cat /sys/class/thermal/thermal_zone0/temp
      printf '\\n'; cat /proc/net/dev
      for i in wl0 wl1; do printf 'PHY %s ' "$i"; wl -i "$i" phy_tempsense; done`));
  }
  if (groups.includes('client')) {
    script.push(`for i in ${bss.join(' ')}; do
      printf '@BSS %s\\n' "$i"
      r=$(wl -i "$i" assoclist)
      rc=$?
      printf 'RC %s\\n' "$rc"
      [ "$rc" = 0 ] || continue
      printf '%s\\n' "$r"
      printf '%s\\n' "$r" | awk '/^assoclist [[:xdigit:]:]+$/ {print $2}' | head -n 160 |
        while read -r m; do
          case "$m" in ??:??:??:??:??:??) ;; *) continue;; esac
          printf '@STA %s %s\\n' "$i" "$m"
          wl -i "$i" sta_info "$m"
        done
    done`, q('ROSTER', rosterQuery), q('MESHSTA',stationQuery), q('NAMES',clientNamesQuery), q('CLIENTNAMES',clientsQuery));
  }
  if (groups.includes('mesh')) {
    script.push(q('MESHWIFI', wifiQuery), q('MESHETH', ethQuery), q('NODES',nodeQuery));
    if (!groups.includes('client')) script.push(q('ROSTER',rosterQuery));
  }
  if (groups.includes('log')) {
    script.push(q('LOG', `for f in /tmp/syslog.log-1 /tmp/syslog.log; do
      [ -r "$f" ] && tail -n 500 "$f"
    done
    printf '\\n'`));
  }
  return `${script.join('\n')}\nexit 0\n`;
}

export function sshFailure(stderr, code) {
  if (/no matching host key type|no matching key exchange|no matching cipher/i.test(stderr)) {
    return 'SSH algorithms offered by the server are incompatible with this client.';
  }
  if (/remote host identification has changed|host key verification failed|no .*host key is known/i.test(stderr)) {
    return 'SSH host key verification failed';
  }
  if (/permission denied|too many authentication failures/i.test(stderr)) return 'SSH authentication was rejected';
  if (/connection refused/i.test(stderr)) return 'The SSH port refused the connection.';
  if (/connection timed out|operation timed out/i.test(stderr)) return 'The SSH connection timed out.';
  if (/no route to host|network is unreachable/i.test(stderr)) return 'The SSH host is unreachable from the container.';
  if (/connection reset|connection closed|broken pipe/i.test(stderr)) return 'The SSH connection closed before diagnostics finished.';
  if (/exec request failed|shell request failed|administratively prohibited/i.test(stderr)) {
    return 'The SSH server rejected the remote diagnostic shell.';
  }
  return code===255||code==null ? 'The SSH session ended before diagnostics finished.'
    : 'The remote diagnostic shell exited with status '+code+'.';
}

export function ssh(router, script, signal) {
  const args = ['-T','-o','BatchMode=yes','-o','ConnectTimeout=6',
    '-o','StrictHostKeyChecking=yes','-o','ClearAllForwardings=yes','-o','ForwardAgent=no',
    '-o','ForwardX11=no','-o','ControlMaster=no','-o','ServerAliveInterval=4','-o','ServerAliveCountMax=1'];
  if (!router.useSshConfig) args.push('-F',process.platform === 'win32' ? 'NUL' : '/dev/null',
    '-o',`UserKnownHostsFile=${router.knownHosts}`,'-o','GlobalKnownHostsFile=none',
    '-o','IdentitiesOnly=yes','-i',router.identity,'-p',String(router.port),'-l',router.user);
  args.push(router.host,'sh','-s');
  return new Promise((resolve,reject) => {
    const timeout=AbortSignal.timeout(14000);
    const child = spawn('ssh',args,{windowsHide:true,signal:AbortSignal.any([signal,timeout])});
    let output = '';
    let stderr = '';
    let oversized = false;
    child.stdout.setEncoding('utf8').on('data',chunk => {
      if (output.length+chunk.length > 3_000_000) { oversized = true; child.kill(); }
      else output += chunk;
    });
    child.stderr.setEncoding('utf8').on('data',chunk => { if (stderr.length<2000) stderr+=chunk; });
    child.stdin.on('error',() => {});
    child.once('error',error=>reject(timeout.aborted?new Error('The SSH diagnostic batch timed out.'):error));
    child.once('close',code => {
      if (code === 0 && !oversized) resolve(output);
      else if (oversized) reject(new Error('SSH output exceeded the collection limit.'));
      else reject(new Error(sshFailure(stderr,code)));
    });
    child.stdin.end(script);
  });
}

export function sections(output) {
  const items = [];
  for (const line of output.split(/\r?\n/)) {
    const marker = line.match(/^@([A-Z]+)(?: ([\w.: ]+))?$/);
    if (marker) items.push({tag:marker[1], args:(marker[2] ?? '').split(' '), lines:[]});
    else items.at(-1)?.lines.push(line);
  }
  return items;
}
const get = (items, tag) => items.find(item => item.tag===tag)?.lines.join('\n').trim();
export function radioFields(block) {
  const lines = block.split('\n');
  const i = lines.findIndex(line => /^chspec\s+tx\s+inbss/.test(line));
  const observation = {};
  if (i >= 0 && /^version:\s*4\b/m.test(block)) {
    const fields = lines[i].trim().split(/\s+/);
    const values = (lines[i+1] ?? '').trim().split(/\s+/);
    for (const [index, name] of fields.entries()) {
      if (values[index] && index) observation[name] = Number(values[index]);
    }
  }
  const values = {
    channel:matches(block,/^chanspec=(\d+)/m),
    width:matches(block,/Chanspec:.*?\s(\d+)\s?MHz/i),
    up:matches(block,/^status=([01])$/m), busy:observation.busy>=0 && observation.busy<=100 ? observation.busy : undefined,
    noise:validSignal(observation.knoise),txAirtime:observation.tx,inBss:observation.inbss,obss:observation.obss,
  };
  const counters = Object.fromEntries(Object.entries(metricKeys).map(([key,name]) => [
    name,matches(block,new RegExp(`(?:^|\\s)${key}\\s+(\\d+)(?=\\s|$)`,'m')),
  ]));
  const dfs = block.match(/^state (.*?) time elapsed/m)?.[1];
  return {values,counters,dfs,channelState:observation,chanspec:block.match(/^chanspec=(.*)$/m)?.[1]};
}
export function stationFields(block) {
  const rssi = validSignal(matches(block,/smoothed rssi:\s*(-?\d+)/i));
  const tx = matches(block,/rate of last tx pkt:\s*(\d+)\s*kbps/i);
  const rx = matches(block,/rate of last rx pkt:\s*(\d+)\s*kbps/i);
  const lines = block.split('\n');
  const nrate = direction => lines[lines.findIndex(line => line.trim()===`${direction} nrate`)+1] ?? '';
  const txN = nrate('tx');
  const rxN = nrate('rx');
  const cap = block.match(/^\s*flags .*?:\s*(.*)$/m)?.[1];
  const protocol = /^(eht|he|vht|ht)\s/i.exec(txN.trim())?.[1]?.toUpperCase()
    ?? (/\bmcs index\b/i.test(txN) ? 'HT' : undefined);
  return {
    values:{rssi, txRate:tx>0 ? tx/1000 : undefined,rxRate:rx>0 ? rx/1000 : undefined,
      width:matches(block,/link bandwidth\s*=\s*(\d+)/i),
      age:matches(block,/in network\s+(\d+)\s+seconds/i),
      nssTx:matches(txN,/\bNss\s+(\d+)/i),nssRx:matches(rxN,/\bNss\s+(\d+)/i)},
    counters:{txBytes:matches(block,/tx ucast bytes:\s*(\d+)/i),
      rxBytes:matches(block,/rx ucast bytes:\s*(\d+)/i),retries:matches(block,/tx pkts retries:\s*(\d+)/i),
      txFrames:matches(block,/tx total pkts sent:\s*(\d+)/i),txFail:matches(block,/tx failures:\s*(\d+)/i),
      rxError:matches(block,/rx decrypt failures:\s*(\d+)/i)},
    protocol, powerSave: block.match(/(?:^|\n)\s*flags.*\bPS\b/) ? 'Driver power-save flag' : undefined,
    capabilities:cap,
  };
}
const diff = (current, previous) => Number.isSafeInteger(current) && Number.isSafeInteger(previous)
  && current >= previous ? current - previous : undefined;
function derived(counters, prev, ts, boot, age) {
  if (!prev || !boot || boot!==prev.boot || ts<=prev.ts || ts-prev.ts>200
    || (age !== undefined && prev.age!==undefined && (age<prev.age || (age-prev.age)<(ts-prev.ts)-12))
    || (counters.reset!==undefined && prev.counters.reset!==undefined && counters.reset!==prev.counters.reset)) return {};
  const d = Object.fromEntries(Object.entries(counters).map(([key,value]) => [key,diff(value,prev.counters[key])]));
  const seconds = ts-prev.ts;
  return {txMbps:d.txBytes*8/seconds/1e6,rxMbps:d.rxBytes*8/seconds/1e6,
    retry:d.txFrames>0 ? d.retries/d.txFrames : undefined,txError:d.txError/seconds,rxError:d.rxError/seconds,
    txFail:d.txFail/seconds,txDrop:d.txDrop/seconds,rxDrop:d.rxDrop/seconds,phyError:d.phyError/seconds};
}
const toRows = data => data ? data.split('\n').filter(line => line.includes('|')).map(line => line.split('|')) : [];
const sourceNumber = value => value==='' || value===undefined || !Number.isFinite(Number(value)) ? undefined : Number(value);

export class RouterDecoder {
  constructor(config) {
    this.config = config;
    this.counterState = new Map();
    this.lastClients = new Map();
    this.lastRadios = new Map();
    this.meshTimes = new Map();
    this.nodeMeta = new Map();
    this.mainId = 'PRIMARY';
    this.boot = '';
  }
  rates(key, counter, ts, boot, age) {
    const rates = derived(counter,this.counterState.get(key),ts,boot,age);
    this.counterState.set(key,{counters:counter,ts,boot,age});
    return rates;
  }
  label(id) { return this.config.apNames.get(id) || this.nodeMeta.get(id)?.name || (id===this.mainId ? this.config.router.name : id); }
  decode(output, groups, ts = epoch()) {
    const items = sections(output);
    const clock = get(items,'CLOCK')?.split(/\s+/) ?? [];
    const routerNow = Number(clock[0]) || ts;
    const remoteBoot = get(items,'BOOT') ?? '';
    const boot = /^[a-f0-9-]{36}$/i.test(remoteBoot) ? remoteBoot : '';
    const firmware = get(items,'IDENTITY')?.split('\n') ?? [];
    const samples = [];
    const events = [];
    const issues = {};
    const event = (type,detail,subject='',ap='',band='',at=ts,key=String(at)) =>
      events.push({id:sha([type,subject,ap,band,key,detail].join('|')),ts:at,type,subject,ap,band,detail});
    const add = (kind,subject,values,meta={},ap='',band='',at=ts) =>
      samples.push({ts:at,kind,subject,values,meta,ap,band});
    if (firmware[0]?.trim()!=='RT-BE86U') {
      return {samples,events,issues:Object.fromEntries(groups.map(group => [group,
        firmware[0] ? 'Router model is outside the verified RT-BE86U collector' : 'Router identity is unavailable']))};
    }
    if (boot && this.boot!==boot) {
      if (this.boot) event('reboot','Router boot identity changed');
      this.boot=boot;
      this.counterState.clear();
      this.lastRadios.clear();
      this.lastClients.clear();
      this.meshTimes.clear();
    }
    for (const node of parseJson(get(items,'NODES'),[])) {
      const id = node?.mac?.toUpperCase();
      if (!macPattern.test(id ?? '')) continue;
      const path = Number(node.re_path);
      this.nodeMeta.set(id,{name:node.alias || node.model_name || id,ip:node.ip,model:node.model_name,
        backhaul:[1,16,32,64].includes(path) ? 'Ethernet' : path===2 ? '2.4 GHz' : path===128 ? '6 GHz' : undefined});
    }
    const wifi = toRows(get(items,'MESHWIFI'));
    const eth = toRows(get(items,'MESHETH'));
    const stations = toRows(get(items,'MESHSTA'));
    const roster = parseJson(get(items,'ROSTER'),null);
    const primaryDiag = [...wifi,...stations].reverse().find(row => row[0]===this.config.router.host && macPattern.test(row[1]));
    const localNode = [...this.nodeMeta].find(([,meta]) => meta.ip===this.config.router.host)?.[0];
    if (localNode || primaryDiag) this.mainId=(localNode ?? primaryDiag[1]).toUpperCase();
    if (this.mainId==='PRIMARY' && roster) {
      const active = new Set(this.config.router.bss.filter(i => /\.[14]$/.test(i)));
      const local = Object.entries(roster).sort((a,b) => {
        const n = r => Object.values(r[1]).flatMap(o => Object.values(o ?? {})).filter(o => active.has(o?.ifname)).length;
        return n(b)-n(a);
      }).find(([,groups]) => Object.values(groups).flatMap(o => Object.values(o ?? {})).some(o => active.has(o?.ifname)));
      if (local && macPattern.test(local[0])) this.mainId=local[0].toUpperCase();
    }
    const ap = this.mainId;
    const mainMeta = {source:'SSH driver',apName:this.label(ap),firmware:firmware.slice(1).join('.'),model:'RT-BE86U'};

    if (groups.includes('radio')) {
      let success=0;
      for (const item of items.filter(i => i.tag==='RADIO' && i.args[0] in radioBands)) {
        const iface=item.args[0], band=radioBands[iface];
        const f=radioFields(item.lines.join('\n'));
        if (f.values.up===undefined || f.values.channel===undefined) continue;
        success++;
        const rates=this.rates(`radio:${iface}`,f.counters,ts,boot);
        const old=this.lastRadios.get(iface);
        if (old?.chanspec && f.chanspec && old.chanspec!==f.chanspec) event('channel-change',`${old.chanspec} to ${f.chanspec}`,iface,ap,band);
        if (old?.dfs && f.dfs && old.dfs!==f.dfs) event('dfs',`${old.dfs} to ${f.dfs}`,iface,ap,band);
        if (old && f.counters.reset>old.counters.reset) event('radio-reset','Driver reset counter increased',iface,ap,band);
        if (old && old.values.up!==f.values.up) event('radio-state',f.values.up ? 'Radio driver reported up' : 'Radio driver reported down',iface,ap,band);
        this.lastRadios.set(iface,f);
        add('radio',iface,{...f.values,...rates},{...mainMeta,dfs:f.dfs,chanim:f.channelState,
          busySource:'Broadcom chanim_stats v4'},ap,band);
      }
      if (success<2) issues.radio='One or more physical radios did not return valid driver state';
    }

    if (groups.includes('system')) {
      const block=get(items,'SYSTEM') ?? '';
      const cpuLine=block.match(/^cpu\s+([\d ]+)$/m)?.[1]?.trim().split(/\s+/).map(Number);
      const memory=matches(block,/^MemTotal:\s*(\d+)/m);
      const available=matches(block,/^MemAvailable:\s*(\d+)/m);
      const uptime=matches(block,/^UPTIME\s+([\d.]+)/m);
      if (!cpuLine || !memory || uptime===undefined) issues.system='System counters were incomplete';
      const system={uptime,memory:available>0 && memory>=available ? (memory-available)*100/memory : undefined,
        memAvailable:available/1024,temperature:matches(block,/^THERMAL\s+(-?\d+)/m)/1000};
      const load=block.match(/^LOAD\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/m);
      if (load) [system.load1,system.load5,system.load15]=load.slice(1).map(Number);
      if (cpuLine?.length>=8) {
        const total=cpuLine.slice(0,8).reduce((a,b)=>a+b,0), idle=cpuLine[3]+cpuLine[4];
        const prev=this.counterState.get('cpu');
        const ticks=boot && prev?.boot===boot ? diff(total,prev.total) : 0;
        const idleDiff=diff(idle,prev?.idle);
        if (ticks>0 && idleDiff>=0 && idleDiff<=ticks) system.cpu=(ticks-idleDiff)*100/ticks;
        this.counterState.set('cpu',{boot,total,idle});
      }
      if (block) add('system','router',system,{...mainMeta,boot},ap);
      for (const line of block.split('\n')) {
        const iface=line.match(/^\s*([\w.-]+):\s*([\d ]+)$/);
        if (!iface) continue;
        const n=iface[2].trim().split(/\s+/).map(Number);
        if (n.length<16) continue;
        const counters={rxBytes:n[0],rxError:n[2],rxDrop:n[3],txBytes:n[8],txError:n[10],txDrop:n[11]};
        add('interface',iface[1],this.rates(`if:${iface[1]}`,counters,ts,boot),mainMeta,ap);
      }
      for (const iface of ['wl0','wl1']) {
        const temperature=matches(block,new RegExp(`^PHY ${iface} (\\d+)`,'m'));
        if (temperature!==undefined) {
          const radio=samples.find(s=>s.kind==='radio' && s.subject===iface);
          if (radio) radio.values.phyTemperature=temperature;
          else add('radio',iface,{phyTemperature:temperature},mainMeta,ap,radioBands[iface]);
        }
      }
    }

    const latestRoster=new Map();
    let freshRoster=false;
    for (const [node, bands] of Object.entries(roster ?? {})) {
      const nodeId=node.toUpperCase();
      if (!macPattern.test(nodeId) || !bands || typeof bands!=='object') continue;
      const clients=[];
      for (const [group,entries] of Object.entries(bands)) {
        const band=diagBand(group.split('_')[0]);
        if (!band) continue;
        for (const [mac, data] of Object.entries(entries ?? {})) {
          const last=Number(data?.ts);
          if (!macPattern.test(mac) || !Number.isFinite(last) || routerNow-last>210 || last>routerNow+60) continue;
          freshRoster=true;
          clients.push({mac:mac.toUpperCase(),band,iface:data.ifname,last,auth:data.wifi_auth});
        }
      }
      latestRoster.set(nodeId,clients);
    }
    if (groups.includes('client')) {
      const primary=new Map();
      const bss=items.filter(i => i.tag==='BSS');
      const validBss=bss.filter(item => item.lines.includes('RC 0'));
      if (bss.length!==validBss.length || !validBss.length) issues.client='One or more configured BSS queries failed';
      for (const item of validBss) {
        for (const line of item.lines) {
          const mac=line.match(/^assoclist (.+)$/)?.[1]?.toUpperCase();
          if (mac && macPattern.test(mac)) primary.set(mac,{iface:item.args[0],band:radioBands[item.args[0].split('.')[0]]});
        }
      }
      const names=parseJson(get(items,'NAMES'));
      const ips=parseJson(get(items,'CLIENTNAMES'));
      const staMap=new Map(items.filter(i=>i.tag==='STA').map(i=>[i.args[1]?.toUpperCase(),i]));
      const meshSta=new Map();
      for (const row of stations) {
        const recordTime=Number(row[15]);
        if (routerNow-recordTime<=150 && recordTime<=routerNow+10) meshSta.set(`${row[1]?.toUpperCase()}|${row[2]?.toUpperCase()}|${row[3]}`,row);
      }
      const current=new Map();
      for (const [mac,x] of primary) current.set(mac,{...x,ap,source:'SSH association census',seen:ts});
      for (const [node,list] of latestRoster) {
        if (node===ap) continue;
        for (const client of list) {
          if (primary.has(client.mac) || (current.get(client.mac)?.last ?? 0)>client.last) continue;
          current.set(client.mac,{...client,ap:node,source:'AiMesh client cache',seen:ts-(routerNow-client.last)});
        }
      }
      for (const [mac,x] of current) {
        const info=names[mac] ?? names[mac.toLowerCase()] ?? {};
        const cached=(ips[x.ap]?.[Object.keys(ips[x.ap] ?? {}).find(k=>ips[x.ap][k]?.[mac])])?.[mac];
        const reading=staMap.get(mac);
        const raw=reading?.lines.join('\n') ?? '';
        let fields={values:{},counters:{}};
        let dataSource=x.source;
        const row=meshSta.get(`${x.ap}|${mac}|${x.band==='2.4 GHz'?'2G':'5G'}`);
        if (x.ap===ap && /^\[VER \d+\]/m.test(raw)) {
          fields=stationFields(raw);
          const noise=this.lastRadios.get(x.iface.split('.')[0])?.values.noise;
          if (fields.values.rssi!==undefined && noise!==undefined) fields.values.snr=fields.values.rssi-noise;
          Object.assign(fields.values,this.rates(`client:${x.ap}:${x.iface}:${mac}`,fields.counters,ts,boot,fields.values.age));
          dataSource='SSH station record';
        } else if (row) {
          const rowTime=Number(row[15]);
          fields.values={rssi:validSignal(Number(row[4])),txRate:Number(row[5])>0 ? Number(row[5]) : undefined,
            rxRate:Number(row[6])>0 ? Number(row[6]) : undefined,age:sourceNumber(row[7]),
            width:Number(row[8])>0 ? Number(row[8]) : undefined,nssTx:Number(row[9])>0?Number(row[9]):undefined,
            nssRx:Number(row[10])>0?Number(row[10]):undefined};
          const key=`mesh-station:${x.ap}:${x.iface}:${mac}`;
          const prev=this.counterState.get(key);
          if (!prev || rowTime>prev.ts) {
            const rates=this.rates(key,{txFrames:Number(row[11]),retries:Number(row[12]),txFail:Number(row[13])},rowTime,boot,fields.values.age);
            Object.assign(fields.values,rates);
          }
          dataSource='AiMesh station diagnostics';
        }
        fields.values.rssi??=validSignal(Number(cached?.rssi));
        add('client',mac,fields.values,{source:dataSource,name:info.nickName?.trim() || info.name?.trim(),
          ip:cached?.ip || info.ip,vendor:info.vendor,iface:x.iface,apName:this.label(x.ap),lastSeen:x.seen,
          auth:x.auth,protocol:fields.protocol,capabilities:fields.capabilities,powerSave:fields.powerSave},x.ap,x.band);
        const old=this.lastClients.get(mac);
        const reliable=x.ap===ap ? validBss.length>0 : freshRoster;
        if (old && reliable && (old.ap!==x.ap || old.band!==x.band)) {
          const type=old.ap!==x.ap ? 'roam' : 'band-change';
          event(type,`${this.label(old.ap)} ${old.band} → ${this.label(x.ap)} ${x.band}`,mac,x.ap,x.band);
          for (const key of this.counterState.keys()) {
            if (key.endsWith(`:${mac}`) && !key.startsWith(`client:${x.ap}:${x.iface}:`)) this.counterState.delete(key);
          }
        } else if (old?.missing && reliable) event('reconnect','Observed again in the association census',mac,x.ap,x.band);
        this.lastClients.set(mac,{...x,seen:ts});
      }
      const cadence=this.config.intervals.client/1000;
      for (const [mac,old] of this.lastClients) {
        if (current.has(mac)) continue;
        if (ts-old.seen>86400) { this.lastClients.delete(mac); continue; }
        const complete=old.ap===ap ? validBss.length===this.config.router.bss.length : Boolean(roster);
        if (complete && !old.missing && ts-old.seen>=Math.max(cadence*2,90)) {
          event('disappearance','Absent from multiple association snapshots',mac,old.ap,old.band);
          this.lastClients.set(mac,{...old,missing:true});
        }
      }
      if (validBss.length) for (const [iface,band] of Object.entries(radioBands)) {
        const radio=samples.find(s=>s.kind==='radio' && s.subject===iface);
        const clients=[...primary.values()].filter(x=>x.band===band).length;
        if (radio) radio.values.clients=clients;
        else add('radio',iface,{clients},mainMeta,ap,band);
      }
    }

    if (groups.includes('mesh')) {
      const addTraffic=(row,key,isWifi) => {
        const node=row[1].toUpperCase();
        const at=Number(row[isWifi?4:3]);
        const previous=this.meshTimes.get(key);
        if (previous && at<=previous.at) return;
        this.meshTimes.set(key,{at,tx:Number(row[isWifi?8:6]),rx:Number(row[isWifi?9:7])});
        if (at>routerNow+10 || routerNow-at>240 || !previous || at-previous.at<15 || at-previous.at>120) return;
        const tx=Number(row[isWifi?6:4]),rx=Number(row[isWifi?7:5]);
        if (Number(row[isWifi?8:6])<previous.tx || Number(row[isWifi?9:7])<previous.rx) return;
        const band=isWifi ? diagBand(row[3]) : 'Ethernet';
        const rate=at-previous.at;
        add('mesh',key,{txMbps:tx*8/rate/1e6,rxMbps:rx*8/rate/1e6,
          noise:isWifi ? validSignal(Number(row[5])) : undefined},
        {apName:this.label(node),source:isWifi?'AiMesh Wi-Fi interface diagnostics':'AiMesh Ethernet diagnostics',
          nodeIp:row[0],iface:row[2],backhaul:!isWifi&&row[2]==='BH'?'Ethernet':this.nodeMeta.get(node)?.backhaul},node,band,ts-(routerNow-at));
      };
      for (const [isWifi,data] of [[true,wifi],[false,eth]]) {
        const byKey=new Map();
        for (const row of data) {
          if (!macPattern.test(row[1] ?? '')) continue;
          const key=`${row[1].toUpperCase()} / ${row[2]}`;
          const prev=byKey.get(key) ?? [];
          prev.push(row);
          byKey.set(key,prev);
        }
        for (const [key,rows] of byKey) {
          for (const row of rows.slice(-3)) addTraffic(row,key,isWifi);
        }
      }
      const observed=new Set([...wifi,...eth].filter(row=>routerNow-Number(row[wifi.includes(row)?4:3])<=180)
        .map(row=>row[1]?.toUpperCase()).filter(id=>macPattern.test(id ?? '')));
      for (const [id,list] of latestRoster) if (list.length) observed.add(id);
      for (const id of new Set([...this.nodeMeta.keys(),...observed])) {
        if (id===ap) continue;
        const list=latestRoster.get(id) ?? [];
        const meta=this.nodeMeta.get(id) ?? {};
        const fresh=observed.has(id);
        const successful=Boolean(roster||wifi.length||eth.length);
        const old=this.counterState.get(`node:${id}`);
        if (successful && old && old.fresh!==fresh) event(fresh?'backhaul-reconnect':'backhaul-gap',
          fresh?'Node telemetry resumed':'Node telemetry is stale or absent',id,id);
        if (successful) this.counterState.set(`node:${id}`,{fresh});
        add('mesh',id,{clients:fresh && roster ? new Set(list.map(c=>c.mac)).size : undefined},
          {source:'AiMesh topology and diagnostics',apName:this.label(id),nodeIp:meta.ip,model:meta.model,
            backhaul:eth.some(row=>row[1]?.toUpperCase()===id && row[2]==='BH' && routerNow-Number(row[3])<=180)
              ? 'Ethernet' : meta.backhaul,observed:fresh},id);
      }
      if (!roster && !wifi.length && !eth.length) issues.mesh='No AiMesh cache or diagnostic database returned data';
    }

    if (groups.includes('log')) {
      const body=get(items,'LOG');
      if (body===undefined) issues.log='System log section is unavailable';
      const times=new Map();
      for (const line of (body ?? '').split('\n')) {
        const clean=line.trim().slice(0,1200);
        if (!clean) continue;
        const mac=clean.match(/(?:[\da-f]{2}:){5}[\da-f]{2}/i)?.[0]?.toUpperCase() ?? '';
        const type=/Deauth|Disassoc/i.test(clean) ? 'driver-disconnect'
          : /wlceventd.*(?:ReAssoc|Assoc|Auth)/i.test(clean) ? 'driver-association'
          : /(?:radar|dfs)/i.test(clean) ? 'dfs-log'
          : /acsd.*chan|channel switch/i.test(clean) ? 'channel-log'
          : /(?:failed|error|timeout|watchdog|crash)/i.test(clean) ? 'system-warning' : 'system-log';
        const offset=/^[+-]\d{4}$/.test(clock[1]) ? clock[1] : '+0000';
        const localYear=new Date(routerNow*1000+Number(offset.slice(0,3))*3600000).getUTCFullYear();
        const header=clean.match(/^([A-Z][a-z]{2})\s+(\d+)\s+(\d\d:\d\d:\d\d)/);
        let logTime=header ? Date.parse(`${header[1]} ${header[2]} ${localYear} ${header[3]} GMT${offset}`)/1000 : NaN;
        if (header && logTime>routerNow+86400) logTime=Date.parse(`${header[1]} ${header[2]} ${localYear-1} ${header[3]} GMT${offset}`)/1000;
        const at=Number.isFinite(logTime) && logTime<=routerNow+300 && Math.abs(routerNow-ts)<86400
          ? logTime : ts;
        const count=(times.get(clean) ?? 0)+1;
        times.set(clean,count);
        const iface=clean.match(/\b(wl[01](?:\.\d+)?):/)?.[1];
        event(type,clean,mac,ap,radioBands[iface?.split('.')[0]] ?? '',at,`${boot}|${localYear}|${count}`);
      }
    }
    for (const [key,value] of this.counterState) if (value.ts && ts-value.ts>86400) this.counterState.delete(key);
    return {samples,events,issues};
  }
}
