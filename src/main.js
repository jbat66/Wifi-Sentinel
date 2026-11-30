import { createServer } from 'node:http';
import { readFileSync, createReadStream, statSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { DatabaseSync, backup } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { loadSettings, macPattern } from './config.js';
import { Store } from './store.js';
import { Collector } from './collector.js';
import { bands,severities,symptoms,epoch,parseJson } from './metrics.js';
import { readTime } from './time.js';
import { Auth, InputError, RateLimit } from './auth.js';
import { ConnectionSettings, firewallReady } from './connection.js';
import { observationClient, observations } from './analysis.js';
import * as view from './views.js';

const assets=new Map([
  ['app.css','text/css'],
  ['app.js','text/javascript'],
  ['favicon.ico','image/vnd.microsoft.icon'],
  ['favicon.png','image/png'],
  ['icon-192.png','image/png'],
  ['icon-512.png','image/png'],
  ['icon-large.png','image/png'],
].map(([file,type])=>[`/${file}`,[type,readFileSync(new URL(`../public/${file}`,import.meta.url))]]));
const version=readFileSync(new URL('../VERSION',import.meta.url),'utf8').trim();
function formText(params,field,max) {
  const text=(params.get(field) ?? '').trim();
  if (text.length>max || /[\0\x01-\x08\x0b\x0c\x0e-\x1f]/.test(text)) throw new InputError(`Check the ${field} field.`);
  return text;
}
export function parseIncident(params,current,now=epoch()) {
  const startText=formText(params,'start',28),endText=formText(params,'end',28);
  const start=readTime(startText),end=endText?readTime(endText):null;
  if (!(start>=946684800 && start<=now+60) || (endText && !(end>=start && end<=now+60))) {
    throw new InputError('Supply a start and optional end with their UTC offsets, in chronological order.');
  }
  const band=formText(params,'band',20),severity=formText(params,'severity',20);
  if (!bands.includes(band) || !severities.includes(severity)) throw new InputError('Choose a valid band and severity.');
  const chosen=[...new Set(params.getAll('symptom'))];
  const devices=[...new Set(params.getAll('device').map(x=>x.toUpperCase()))];
  if (!chosen.every(x=>symptoms.includes(x)) || devices.length>350 || !devices.every(x=>macPattern.test(x))) {
    throw new InputError('Choose symptoms and devices from the available entries.');
  }
  if (!current) throw new InputError('The incident is no longer available.');
  return {start,end,band,severity,symptoms:chosen,devices,description:formText(params,'description',200),notes:formText(params,'notes',3000)};
}
function secure(res) {
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Referrer-Policy','same-origin');
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
}
function send(res,body,status=200,type='text/html') {
  res.writeHead(status,{'Content-Type':type.startsWith('text/')?`${type}; charset=utf-8`:type});
  res.end(body);
}
function redirect(res,path) {res.writeHead(303,{Location:path});res.end();}
async function form(req,ctx) {
  const origin=req.headers.origin;
  if (req.headers['sec-fetch-site']==='cross-site'
    || (origin && !['http://'+req.headers.host,'https://'+req.headers.host].includes(origin))
    || !/^application\/x-www-form-urlencoded(?:;|$)/i.test(req.headers['content-type'] ?? '')) {
    throw new InputError('The request did not come from a supported browser form.');
  }
  const chunks=[];
  let size=0;
  for await (const chunk of req) {
    size+=chunk.length;
    if (size>104000) throw new InputError('The form is too large.');
    chunks.push(chunk);
  }
  const params=new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
  if (!ctx.auth.validCsrf(req,params.get('csrf') ?? '',ctx.session)) throw new InputError('Refresh the page and submit the form again.');
  return params;
}
const csvCell=value=>{
  let text=String(value ?? '');
  if (typeof value==='string' && /^[\s]*[=+\-@]/.test(text)) text="'"+text;
  return `"${text.replaceAll('"','""')}"`;
};
function* dataRows(db,from,to,includeRollups=true) {
  const q=db.prepare('SELECT * FROM samples WHERE ts BETWEEN ? AND ? ORDER BY ts');
  for (const row of q.iterate(from,to)) {
    const {values_json,meta_json,...data}=row;
    yield {...data,values:parseJson(values_json),meta:parseJson(meta_json)};
  }
  if (includeRollups) for (const row of db.prepare('SELECT * FROM rollup WHERE ts BETWEEN ? AND ? ORDER BY resolution,ts').iterate(from,to)) {
    const {stats,...data}=row;
    yield {...data,stats:parseJson(stats)};
  }
}
function* sampleFile(rows,type) {
  if (type==='csv') {
    yield 'timestamp_utc,resolution_seconds,kind,subject,access_point,band,measurement,value,observations,min,max\r\n';
    for (const row of rows) {
      const stamp=new Date(row.ts*1000).toISOString();
      for (const [key,value] of Object.entries(row.values??row.stats)) {
        const numbers=Array.isArray(value)?[value[0]/value[1],value[1],value[2],value[3]]:[value,1,'',''];
        yield [stamp,row.resolution??0,row.kind,row.subject,row.ap,row.band,key,...numbers].map(csvCell).join(',')+'\r\n';
      }
    }
  } else {
    let delimiter='';
    yield '[';
    for (const row of rows) {
      yield delimiter+JSON.stringify(row);
      delimiter=',\n';
    }
    yield ']';
  }
}
async function download(res,config,from,to,type,incident) {
  const db=new DatabaseSync(config.database,{readOnly:true});
  db.exec('PRAGMA query_only=ON;PRAGMA busy_timeout=5000');
  try {
    const rows=dataRows(db,from,to,!incident);
    if (incident) {
      const events=db.prepare('SELECT ts,type,subject,ap,band,detail FROM events WHERE ts BETWEEN ? AND ? ORDER BY ts');
      function* packet() {
        yield `{"incident":${JSON.stringify(incident)},"samples":`;
        yield* sampleFile(rows,'json');
        yield ',"events":[';
        let delim='';
        for (const event of events.iterate(from,to)) {
          yield delim+JSON.stringify(event);
          delim=',\n';
        }
        yield ']}';
      }
      res.writeHead(200,{'Content-Type':'application/json','Content-Disposition':`attachment; filename="incident-${incident.id}.json"`});
      await pipeline(Readable.from(packet()),res);
    } else {
      res.writeHead(200,{'Content-Type':type==='csv'?'text/csv; charset=utf-8':'application/json',
        'Content-Disposition':`attachment; filename="wifi-sentinel-telemetry.${type}"`});
      await pipeline(Readable.from(sampleFile(rows,type)),res);
    }
  } finally { db.close(); }
}
async function backupFile(req,res,ctx) {
  if (ctx.runtime.backupBusy) return send(res,view.message(ctx,'Backup in progress','Try again once the current backup completes.','/storage'),409);
  ctx.runtime.backupBusy=true;
  let dir;
  let source;
  try {
    dir=await mkdtemp(join(tmpdir(),'wifi-sentinel-'));
    const path=join(dir,'sentinel.sqlite');
    source=new DatabaseSync(ctx.config.database,{readOnly:true});
    await backup(source,path,{rate:128});
    const name=`wifi-sentinel-${new Date().toISOString().slice(0,10)}.sqlite`;
    res.writeHead(200,{'Content-Type':'application/vnd.sqlite3','Content-Length':statSync(path).size,
      'Content-Disposition':`attachment; filename="${name}"`});
    await pipeline(createReadStream(path),res);
  } finally {
    source?.close();
    ctx.runtime.backupBusy=false;
    if (dir) await rm(dir,{recursive:true,force:true});
  }
}
function healthy(ctx) {
  return epoch()-ctx.collector.heartbeat<30 && ctx.store.db.prepare('SELECT 1 AS ok').get().ok===1;
}

export function buildServer(application) {
  return createServer({requestTimeout:15000,headersTimeout:10000,maxHeaderSize:8192},async(req,res)=>{
    secure(res);
    let path='/';
    const ctx={...application,session:application.auth.session(req),csrf:''};
    try {
      const url=new URL(req.url,'http://localhost');
      if (!req.url.startsWith('/') || req.url.startsWith('//') || url.host!=='localhost') throw new InputError('Invalid request path.');
      path=decodeURIComponent(url.pathname);
      const method=req.method;
      if (path==='/healthz' && method==='GET') {
        const ready=healthy(ctx);
        return send(res,ready?'ok\n':'unavailable\n',ready?200:503,'text/plain');
      }
      if (!['GET','POST'].includes(method)) return send(res,'Method not allowed',405,'text/plain');
      if (method==='GET' && assets.has(path)) {
        const [type,bytes]=assets.get(path);
        return send(res,bytes,200,type);
      }
      ctx.csrf=ctx.auth.csrfFor(req,res,ctx.session);
      const admin=ctx.auth.admin();
      if (!admin || !ctx.session) {
        const entry=admin?'/login':'/setup';
        if (path!==entry) return redirect(res,entry);
        if (method==='GET') return send(res,view.authPage(ctx,!admin,'','',url.searchParams.get('created')==='yes'));
        try {
          const fields=await form(req,ctx);
          const username=(fields.get('username') ?? '').trim();
          const password=fields.get('password') ?? '';
          if (!admin) {
            ctx.auth.allowAttempt(req);
            await ctx.auth.create(username,password,fields.get('confirm') ?? '');
            return redirect(res,'/login?created=yes');
          }
          if (await ctx.auth.signIn(req,res,username,password)) return redirect(res,'/');
          return send(res,view.authPage(ctx,false,'The username or password is incorrect.',username),401);
        } catch(error) {
          if (!(error instanceof InputError || error instanceof RateLimit)) throw error;
          return send(res,view.authPage(ctx,!admin,error.message),error instanceof RateLimit?429:400);
        }
      }
      if (path==='/login' || path==='/setup') return redirect(res,'/');
      if (path==='/logout' && method==='POST') {
        await form(req,ctx);
        ctx.auth.signOut(res,ctx.session);
        return redirect(res,'/login');
      }
      if (path==='/observations/visibility' && method==='POST') {
        const fields=await form(req,ctx);
        const id=fields.get('observation');
        const action=fields.get('action');
        const rawMac=fields.get('client');
        const mac=macPattern.test(rawMac ?? '')?rawMac.toUpperCase():'';
        if ((!mac && !/^[a-f0-9]{64}$/.test(id ?? '')) || !['ignore','restore'].includes(action)) {
          throw new InputError('Choose a valid observation.');
        }
        const clientPage=mac && fields.get('return')==='client';
        if (mac) {
          if (action==='restore') ctx.store.restoreClient(mac);
          else if (ctx.store.knowsClient(mac)) {
            ctx.store.ignoreClient(mac,observations(ctx.store,ctx.config).filter(item=>observationClient(item)===mac));
          } else throw new InputError('Choose a known client.');
        } else if (action==='restore') ctx.store.restoreObservation(id);
        else {
          const current=observations(ctx.store,ctx.config);
          const observation=current.find(item=>item.id===id);
          const client=observation && observationClient(observation);
          if (client) ctx.store.ignoreClient(client,current.filter(item=>observationClient(item)===client));
          else if (observation) ctx.store.ignoreObservation(observation);
        }
        if (clientPage) return redirect(res,`/clients/${encodeURIComponent(mac)}#observations`);
        const show=fields.get('show')==='ignored'?'?show=ignored':'';
        return redirect(res,`/${show}#recent-observations`);
      }
      if (path==='/settings') {
        if (method==='GET') return send(res,view.settingsPage(ctx,'',url.searchParams.get('saved')==='yes'));
        let fields;
        try {
          fields=await form(req,ctx);
          ctx.connection.save(fields);
          ctx.collector.reconfigure();
          return redirect(res,'/settings?saved=yes');
        } catch(error) {
          if (!(error instanceof InputError)) throw error;
          return send(res,view.settingsPage(ctx,error.message,false,fields),400);
        }
      }
      if (path==='/settings/pfsense') {
        if (method==='GET') return send(res,view.firewallSettingsPage(ctx,{saved:url.searchParams.get('saved')==='yes'}));
        let fields;
        try {
          fields=await form(req,ctx);
          ctx.connection.saveFirewall(fields);
          ctx.collector.reconfigureFirewall();
          return redirect(res,'/settings/pfsense?saved=yes');
        } catch(error) {
          if (!(error instanceof InputError)) throw error;
          return send(res,view.firewallSettingsPage(ctx,{error:error.message,fields}),400);
        }
      }
      if (method==='POST' && (path==='/pfsense/test' || path==='/pfsense/capture')) {
        await form(req,ctx);
        const capture=path==='/pfsense/capture';
        const results=ctx.config.mode==='live' && firewallReady(ctx.config)
          ? await ctx.collector.firewallDiagnostics(capture)
          : {error:'Configure pfSense in live mode before running SSH checks.'};
        if (capture) return send(res,view.firewallPage(ctx,{capture:results}),results.error?400:200);
        return send(res,view.firewallSettingsPage(ctx,{test:results}),results.error?400:200);
      }
      if (path==='/probes/add') {
        if (method==='GET') return send(res,view.addProbePage(ctx));
        let fields;
        try {
          fields=await form(req,ctx);
          ctx.connection.addProbe(fields);
          ctx.collector.refreshProbes();
          return redirect(res,'/probes?saved=yes');
        } catch(error) {
          if (!(error instanceof InputError)) throw error;
          return send(res,view.addProbePage(ctx,error.message,fields),400);
        }
      }
      if (path==='/probes/suspend' && method==='POST') {
        const fields=await form(req,ctx);
        const action=fields.get('action');
        const label=fields.get('subject');
        if (!['suspend','resume'].includes(action) || !ctx.config.probes.some(probe=>probe.label===label)) {
          throw new InputError('Choose a configured probe.');
        }
        ctx.connection.suspendProbe(label,action==='suspend');
        ctx.collector.refreshProbes();
        return redirect(res,'/probes');
      }
      if (path==='/probes/edit' || path==='/probes/delete') {
        const params=url.searchParams;
        const target=ctx.config.probes.find(probe=>probe.label===params.get('subject'));
        if (target) {
          if (path==='/probes/delete') {
            if (method==='GET') return send(res,view.deleteProbePage(ctx,target,params));
            await form(req,ctx);
            if (!ctx.config.probes.includes(target)) {
              return send(res,view.message(ctx,'Probe changed','Review the current probe before deleting it.','/probes','Back to probes'),409);
            }
            ctx.connection.deleteProbe(target.label);
            ctx.collector.refreshProbes();
            return redirect(res,'/probes?deleted=yes');
          }
          if (method==='GET') return send(res,view.editProbePage(ctx,target,params));
          let fields;
          try {
            fields=await form(req,ctx);
            const label=ctx.connection.editProbe(target.label,fields);
            ctx.collector.refreshProbes();
            return redirect(res,view.probeHistoryUrl(label,params,true));
          } catch(error) {
            if (!(error instanceof InputError)) throw error;
            return send(res,view.editProbePage(ctx,target,params,error.message,fields),400);
          }
        }
      }
      if (method==='GET') {
        const pages={'/':view.dashboard,'/clients':view.clients,'/probes':view.probes,'/pfsense':view.firewallPage,
          '/history':view.history,'/incidents':view.incidents,'/storage':view.storage};
        if (Object.hasOwn(pages,path)) return send(res,pages[path](ctx,url.searchParams));
        if (path==='/backup') return await backupFile(req,res,ctx);
        if (['/download.csv','/download.json'].includes(path)) {
          const range=view.timeRange(ctx,url.searchParams,'24h');
          if (range.error) throw new InputError(range.error);
          return await download(res,ctx.config,range.from,range.to,path.split('.')[1]);
        }
        if (path==='/capture') {
          const row=ctx.store.db.prepare('SELECT payload FROM raw_captures WHERE ts=? AND source=?')
            .get(Number(url.searchParams.get('ts')),url.searchParams.get('source'));
          if (row) {
            const filename=url.searchParams.get('source')==='pfSense'?'pfsense-capture.txt':'router-capture.txt';
            res.setHeader('Content-Disposition',`attachment; filename="${filename}"`);
            return send(res,row.payload,200,'text/plain');
          }
        }
      }
      if (method==='POST' && path==='/incidents/report') {
        await form(req,ctx);
        return redirect(res,`/incidents/${ctx.store.report(epoch(),ctx.config)}`);
      }
      const intent=/^\/incidents\/([1-9]\d{0,12})(?:\/(resolve|export|delete))?$/.exec(path);
      if (intent) {
        const id=Number(intent[1]),action=intent[2],incident=ctx.store.incident(id);
        if (incident) {
          if (method==='GET' && !action) {
            const mode=url.searchParams.get('view');
            const body=mode==='analysis'?view.incidentPanels(ctx,incident,url.searchParams):
              mode==='timeline'?view.incidentTimeline(ctx,incident,url.searchParams):view.incidentDetail(ctx,incident,url.searchParams);
            return send(res,body);
          }
          if (method==='GET' && action==='delete') return send(res,view.confirmDelete(ctx,incident));
          if (method==='GET' && action==='export') return await download(res,ctx.config,
            incident.start-incident.before_s-incident.baseline_s,(incident.end ?? epoch())+incident.after_s,'json',incident);
          if (method==='POST' && action!=='export') {
            const params=await form(req,ctx);
            if (action==='delete') {ctx.store.deleteIncident(id);return redirect(res,'/incidents');}
            if (action==='resolve') {
              if (incident.end===null) ctx.store.updateIncident(id,{...incident,end:Math.max(incident.start,epoch())});
            } else ctx.store.updateIncident(id,parseIncident(params,incident));
            return redirect(res,`/incidents/${id}`);
          }
        }
      }
      const clientProbe=/^\/clients\/([^/]+)\/probe$/.exec(path);
      if (clientProbe && macPattern.test(clientProbe[1])) {
        const mac=clientProbe[1].toUpperCase();
        const page=view.clientProbePage(ctx,mac);
        if (page) {
          if (method==='GET') return send(res,page);
          let fields;
          try {
            fields=await form(req,ctx);
            ctx.connection.addProbe(fields,mac);
            ctx.collector.refreshProbes();
            return redirect(res,'/probes?saved=yes');
          } catch(error) {
            if (!(error instanceof InputError)) throw error;
            return send(res,view.clientProbePage(ctx,mac,error.message,fields),400);
          }
        }
      }
      const device=/^\/clients\/([^/]+)$/.exec(path);
      if (device && macPattern.test(device[1])) {
        const mac=device[1].toUpperCase();
        const url=`/clients/${encodeURIComponent(mac)}`;
        if (method==='POST') {
          const params=await form(req,ctx);
          ctx.store.addDevice({mac,...Object.fromEntries(['name','type','location','priority','notes'].map(k=>[
            k,formText(params,k,k==='notes'?1000:120)]))},true);
          return redirect(res,url);
        }
        const body=view.clientDetail(ctx,mac,new URLSearchParams(req.url.split('?')[1]));
        if (body) return send(res,body);
      }
      return send(res,view.message(ctx,'Page unavailable','Check the address and try again.'),404);
    } catch (error) {
      if (res.headersSent || res.destroyed) {res.destroy();return;}
      if (error instanceof InputError || error instanceof URIError) {
        const back=/^\/(incidents\/\d+|clients\/[\da-f:]+|storage)(?:\/|$)/i.exec(path)?.[1];
        return send(res,view.message(ctx,'Check your entry',error.message,back?`/${back}`:'/',back?'Return to the form':'Return to overview'),400);
      }
      console.error(error instanceof Error?error.message:'Unexpected request error');
      return send(res,view.message(ctx,'Request failed','The server could not finish this request.'),500);
    }
  });
}
export async function start(config=loadSettings()) {
  const store=new Store(config.database);
  store.db.exec('CREATE TABLE IF NOT EXISTS app_identity(info_name TEXT PRIMARY KEY,info_value TEXT NOT NULL)');
  const mode=store.db.prepare("SELECT info_value FROM app_identity WHERE info_name='mode'").get()?.info_value;
  if (mode && mode!==config.mode) {
    store.close();
    throw new Error('Use different database paths for simulation and live data');
  }
  store.db.prepare("INSERT OR IGNORE INTO app_identity VALUES('mode',?)").run(config.mode);
  let auth,connection;
  try {
    auth=new Auth(store,config);
    await auth.migrate(config);
    connection=new ConnectionSettings(store,config);
    for (const device of config.devices) store.addDevice(device);
  } catch(error) { store.close(); throw error; }
  const collector=new Collector(config,store);
  const ctx={config,store,collector,auth,connection,version,runtime:{}};
  const server=buildServer(ctx);
  await new Promise((resolve,reject)=>{
    server.once('error',reject);
    server.listen(config.port,config.bind,()=>{server.removeListener('error',reject);resolve();});
  }).catch(error=>{store.close();throw error;});
  collector.start();
  let stopping;
  const stop=()=>stopping??=(async()=>{
    const closed=new Promise(resolve=>server.close(resolve));
    const deadline=setTimeout(()=>server.closeAllConnections(),5500).unref();
    await Promise.all([collector.stop(),closed]);
    clearTimeout(deadline);
    store.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    store.close();
  })();
  return {ctx,server,stop};
}
if (process.argv[1] && import.meta.main) {
  try {
    const app=await start();
    const {bind,port,mode}=app.ctx.config;
    console.log(`WiFi Sentinel (${mode}) listening at http://${bind}:${port}`);
    for (const signal of ['SIGINT','SIGTERM']) process.once(signal,()=>app.stop().catch(error=>{console.error(error.message);process.exitCode=1;}));
  } catch(error) {console.error(error.message);process.exitCode=1;}
}
