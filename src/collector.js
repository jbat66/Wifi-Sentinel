import { epoch } from './metrics.js';
import { RouterDecoder, remoteScript, ssh } from './router.js';
import { probe } from './probes.js';
import { demoFrame, seedDemo } from './demo.js';
import { routerReady } from './connection.js';
import { lanAddress } from './config.js';
import { dnsIdentity, lookup } from './dns.js';

const routerGroups=['radio','client','system','mesh','log'];
const sources=[...routerGroups,'probe','dns'];
export class Collector {
  constructor(config,store,log=console) {
    this.config=config;
    this.store=store;
    this.log=log;
    this.decoder=new RouterDecoder(config);
    this.controller=new AbortController();
    this.next={};
    this.tasks=new Set();
    this.routerBusy=false;
    this.probeBusy=false;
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
      this.store.record(demoFrame(ts,['probe']));
      this.status('probe',ts);
      return;
    }
    const targets=this.config.probes.filter(p=>p.enabled);
    if (!targets.length) return;
    const signal=this.controller.signal;
    let unavailable=0;
    let measured=0;
    for (let i=0;i<targets.length && !signal.aborted;i+=6) {
      const active=targets.slice(i,i+6).filter(target=>this.config.probes.includes(target));
      const samples=await Promise.all(active.map(async target=>{
        const {values,detail}=await probe(target,signal);
        return {ts:epoch(),kind:'probe',subject:target.label,values,
          meta:{group:target.group,method:target.method,mac:target.mac,detail,host:target.host,port:target.port,path:target.path}};
      }));
      const chunk=samples.filter((row,index)=>this.config.probes.includes(active[index]));
      if (!signal.aborted && chunk.length) this.store.record(chunk);
      measured+=chunk.length;
      unavailable+=chunk.filter(row=>row.values.success===undefined).length;
    }
    if (!signal.aborted && measured) this.status('probe',ts,unavailable?`${unavailable} of ${measured} probes could not produce a measurement. See Active probes.`:'');
  }
  async runDns() {
    const ts=epoch();
    const resolver=this.config.dnsServer;
    const cached=this.store.dnsNames(resolver);
    const needed=this.store.latestDevices().flatMap(row=>{
      const address=row.meta.ip?.trim();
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
    this.store.db.exec('DELETE FROM collection');
  }
  refreshProbes() {
    this.next.probe=Date.now();
  }
  async stop() {
    clearInterval(this.timer);
    this.controller.abort();
    await Promise.allSettled([...this.tasks]);
  }
}
