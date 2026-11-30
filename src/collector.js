import { epoch } from './metrics.js';
import { RouterDecoder, remoteScript, ssh } from './router.js';
import { probe, probeMonitored } from './probes.js';
import { demoFrame, seedDemo } from './demo.js';
import { firewallReady, routerReady } from './connection.js';
import { lanAddress } from './config.js';
import { dnsIdentity, lookup } from './dns.js';
import { checkFirewall, clientAddress, FirewallDecoder, pfCommands, pfIntervals, readFirewall } from './pfsense.js';

const routerGroups=['radio','client','system','mesh','log'];
const sources=[...routerGroups,'probe','dns'];
export class Collector {
  constructor(config,store,log=console) {
    this.config=config;
    this.store=store;
    this.log=log;
    this.decoder=new RouterDecoder(config);
    this.firewallDecoder=new FirewallDecoder();
    this.firewallController=new AbortController();
    this.firewallNext={};
    this.controller=new AbortController();
    this.next={};
    this.tasks=new Set();
    this.routerBusy=false;
    this.firewallBusy=false;
    this.probeBusy=false;
    this.probeChecks=new Map();
    this.dnsBusy=false;
    this.heartbeat=epoch();
    this.lastErrors=new Map();
  }
  track(promise) {
    const handled=promise.catch(error=>this.log.error(error.message)).finally(()=>this.tasks.delete(handled));
    this.tasks.add(handled);
  }
  status(group,ts,error='') {
    this.store.status(group,ts,error);
    if (error && error!==this.lastErrors.get(group)) this.log.warn(`[${group}] ${error}`);
    if (!error && this.lastErrors.get(group)) this.log.info(`[${group}] collection recovered`);
    this.lastErrors.set(group,error);
  }
  async runRouter(groups) {
    const ts=epoch();
    if (this.config.mode==='demo') {
      this.store.record(demoFrame(ts,groups));
      for (const g of groups) if (g!=='log') this.status(g,ts);
      return;
    }
    const signal=this.controller.signal;
    const router=this.config.router;
    const decoder=this.decoder;
    let output;
    try {
      output=await ssh(router,remoteScript(groups,router.bss),signal);
    } catch (error) {
      if (!signal.aborted) for (const g of groups) this.status(g,ts,error.message);
      return;
    }
    if (signal.aborted) return;
    const result=decoder.decode(output,groups,ts);
    const limit=this.config.rawLimit;
    this.store.record(result.samples,result.events,limit ? {
      ts, source:groups.join(','), payload:Buffer.from(output).subarray(0,limit).toString('utf8'),
    } : undefined);
    for (const g of groups) this.status(g,ts,result.issues[g]);
  }
  async runProbes() {
    const ts=epoch();
    if (this.config.mode==='demo') {
      const inactive=new Set(this.config.probes.filter(target=>!probeMonitored(target)).map(target=>target.label));
      this.store.record(demoFrame(ts,['probe']).filter(row=>!inactive.has(row.subject)));
      this.status('probe',ts);
      return;
    }
    const targets=this.config.probes.filter(probeMonitored);
    if (!targets.length) return;
    const signal=this.controller.signal;
    const attempts=new Map();
    for (let i=0;i<targets.length && !signal.aborted;i+=6) {
      const active=targets.slice(i,i+6).filter(target=>this.config.probes.includes(target));
      const samples=await Promise.all(active.map(async target=>{
        const check=new AbortController();
        this.probeChecks.set(target,check);
        try {
          const {values,detail}=await probe(target,AbortSignal.any([signal,check.signal]));
          return {ts:epoch(),kind:'probe',subject:target.label,values,
            meta:{group:target.group,method:target.method,mac:target.mac,detail,host:target.host,port:target.port,path:target.path}};
        } finally {
          this.probeChecks.delete(target);
        }
      }));
      const chunk=samples.filter((row,index)=>{
        const target=active[index];
        if (!this.config.probes.includes(target)) return false;
        attempts.set(target,row.values.success===undefined);
        return true;
      });
      if (!signal.aborted && chunk.length) this.store.record(chunk);
    }
    const results=[...attempts].filter(([target])=>this.config.probes.includes(target));
    const unavailable=results.filter(([,failed])=>failed).length;
    if (!signal.aborted && results.length) this.status('probe',ts,unavailable?`${unavailable} of ${results.length} probes could not produce a measurement. See Active probes.`:'');
  }
  async runDns() {
    const ts=epoch();
    const resolver=this.config.dnsServer;
    const cached=this.store.dnsNames(resolver);
    const arp=this.store.firewallArp(this.config.firewall.host,ts);
    const {leases}=this.store.firewallDhcp(this.config.firewall.host,ts);
    const needed=this.store.latestDevices().flatMap(row=>{
      const {ip:address}=clientAddress(row,arp,leases);
      if (!lanAddress(address) || ts-row.ts>Math.max(300,2.5*this.config.intervals.client/1000)) return [];
      const result=cached.get(dnsIdentity(row.subject,address));
      if (result && ts-result.checked<(result.hostname?3600:300)) return [];
      return [{mac:row.subject,address,checked:result?.checked ?? 0}];
    }).sort((a,b)=>a.checked-b.checked).slice(0,24);
    const signal=this.controller.signal;
    for (let offset=0;offset<needed.length && !signal.aborted;offset+=6) {
      const resolved=await Promise.all(needed.slice(offset,offset+6).map(async row=>({
        ...row,hostname:await lookup(row.address,resolver,signal),
      })));
      if (!signal.aborted) this.store.saveDns(resolver,resolved);
    }
  }
  start() {
    const now=Date.now();
    for (const key of sources) this.next[key]=now;
    for (const key of Object.keys(pfIntervals)) this.firewallNext[key]=now;
    if (this.config.mode==='demo') seedDemo(this.store,this.config,epoch());
    this.maintainAt=now+5000;
    const schedule=(keys,time)=>{
      for (const key of keys) {
        const step=key==='dns'?10000:this.config.intervals[key];
        this.next[key]+=Math.max(1,Math.floor((time-this.next[key])/step)+1)*step;
      }
    };
    const tick=()=>{
      this.heartbeat=epoch();
      const now=Date.now();
      const due=routerGroups.filter(key=>this.next[key]<=now);
      if (due.length && !this.routerBusy && (this.config.mode==='demo' || routerReady(this.config))) {
        schedule(due,now);
        this.routerBusy=true;
        this.track(this.runRouter(due).finally(()=>{this.routerBusy=false;}));
      }
      if (this.next.probe<=now && !this.probeBusy) {
        schedule(['probe'],now);
        this.probeBusy=true;
        this.track(this.runProbes().finally(()=>{this.probeBusy=false;}));
      }
      if (this.config.mode==='live' && this.next.dns<=now && !this.dnsBusy) {
        schedule(['dns'],now);
        this.dnsBusy=true;
        this.track(this.runDns().finally(()=>{this.dnsBusy=false;}));
      }
      if (this.config.mode==='live' && !this.firewallBusy && !this.firewallDiagnosticsBusy && firewallReady(this.config)) {
        const due=Object.keys(pfIntervals).filter(key=>this.firewallNext[key]<=now);
        if (due.length) {
          for (const key of due) this.firewallNext[key]=now+pfIntervals[key];
          this.firewallBusy=true;
          this.firewallPoll=this.collectFirewall(due).finally(()=>{this.firewallBusy=false;});
          this.track(this.firewallPoll);
        }
      }
      if (this.maintainAt<=now) {
        this.maintainAt=now+300000;
        try {this.store.maintain(this.config);} catch (error) {this.log.error(`Database maintenance: ${error.message}`);}
      }
    };
    this.timer=setInterval(tick,750);
    tick();
  }
  reconfigure() {
    this.controller.abort();
    this.controller=new AbortController();
    this.decoder=new RouterDecoder(this.config);
    const now=Date.now();
    for (const key of sources) this.next[key]=now;
    this.store.db.exec("DELETE FROM collection WHERE source NOT LIKE 'pf:%'");
  }
  reconfigureFirewall() {
    this.firewallController.abort();
    this.firewallController=new AbortController();
    this.firewallDecoder=new FirewallDecoder();
    for (const key of Object.keys(pfIntervals)) this.firewallNext[key]=Date.now();
    this.store.db.exec("DELETE FROM collection WHERE source LIKE 'pf:%'; DELETE FROM firewall_arp; DELETE FROM firewall_dhcp");
  }
  async collectFirewall(groups) {
    const signal=this.firewallController.signal;
    const regular=groups.filter(group=>group!=='dhcp');
    if (regular.length) await this.runFirewall(regular);
    if (!signal.aborted && groups.includes('dhcp')) await this.runFirewall(['dhcp']);
  }
  knownClientMacs() {
    return new Set([...this.store.devices().keys(),...this.store.latestDevices().map(row=>row.subject)]);
  }
  async runFirewall(groups) {
    const signal=this.firewallController.signal;
    const firewall=this.config.firewall;
    const ts=epoch();
    let results;
    try {
      results=await readFirewall(firewall,groups,signal);
    } catch(error) {
      if (!signal.aborted) {
        const failed=groups.includes('dhcp')?['leases','reservations','dhcpLog']:['ssh'];
        for (const key of failed) this.status('pf:'+key,ts,error.message);
      }
      return;
    }
    if (signal.aborted) return;
    const {samples,events,arp,dhcp,dhcpEvents,failures}=this.firewallDecoder.decode(results,firewall,ts);
    if (dhcp || dhcpEvents.length) {
      const known=this.knownClientMacs();
      events.push(...dhcpEvents.filter(event=>known.has(event.subject)));
      if (dhcp) this.store.saveFirewallDhcp(firewall.host,dhcp,known,ts);
    }
    this.store.record(samples,events);
    if (arp) this.store.saveFirewallArp(firewall.host,arp,ts);
    if (!groups.includes('dhcp')) this.status('pf:ssh',ts);
    for (const key of results.keys()) {
      if (key==='dhcp') {
        for (const source of ['leases','reservations']) this.status('pf:'+source,ts,failures[source] ?? failures.dhcp);
      } else this.status('pf:'+key,ts,failures[key]);
    }
  }
  async firewallDiagnostics(capture) {
    if (this.firewallDiagnosticsBusy) return {error:'A pfSense diagnostic check is already running.'};
    this.firewallDiagnosticsBusy=true;
    const signal=this.firewallController.signal;
    try {
      if (this.firewallBusy) await this.firewallPoll;
      const firewall=this.config.firewall;
      const results=await checkFirewall(firewall,signal);
      if (signal.aborted) return {error:'The pfSense connection changed during the check.'};
      const ts=epoch();
      const {dhcp,failures}=new FirewallDecoder().decode(results,firewall,ts);
      const known=dhcp?this.knownClientMacs():null;
      if (dhcp) {
        this.store.saveFirewallDhcp(firewall.host,dhcp,known,ts);
        for (const [name,result] of Object.entries(dhcp)) this.status('pf:'+name,ts,result.issue);
      }
      if (capture && this.config.rawLimit) {
        const payload=Array.from(results,([key,{value}])=>
          pfCommands[key][1]+'\n'+[failures[key],['dhcp','dhcpLog'].includes(key)?undefined:value].filter(Boolean).join('\n'))
          .join('\n\n');
        this.store.record([],[],{ts,source:'pfSense',payload:Buffer.from(payload).subarray(0,this.config.rawLimit).toString('utf8')});
      }
      const checks=Array.from(results.keys()).flatMap(key=>{
        if (key!=='dhcp' || !dhcp) return [[pfCommands[key][1],failures[key] ?? '']];
        return Object.entries(dhcp).map(([name,result])=>{
          const detail=result.rows?`${result.reader || result.backend} · ${result.rows.length} read · ${result.rows.filter(row=>known.has(row.mac)).length} matched to known clients`:'';
          return [name==='leases'?'DHCP leases':'DHCP reservations',result.issue,detail];
        });
      });
      return {checks,stored:capture && this.config.rawLimit>0};
    } catch(error) {
      return {error:signal.aborted?'The pfSense connection changed during the check.':error.message};
    } finally {
      this.firewallDiagnosticsBusy=false;
    }
  }
  refreshProbes() {
    for (const [target,check] of this.probeChecks) {
      if (!this.config.probes.includes(target)) check.abort();
    }
    this.store.db.prepare("DELETE FROM collection WHERE source='probe'").run();
    this.lastErrors.delete('probe');
    this.next.probe=Date.now();
  }
  async stop() {
    clearInterval(this.timer);
    this.controller.abort();
    this.firewallController.abort();
    await Promise.allSettled([...this.tasks]);
  }
}
