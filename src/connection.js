import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { dnsSettings, firewallSettings, routerSettings, probeSettings } from './config.js';
import { InputError } from './auth.js';

const generation = /^[0-9a-f-]{36}$/;
const trim=(params,name)=>String(params.get(name) ?? '').trim();
const normalized=value=>value.replace(/\r\n/g,'\n').trim();
function readSshString(buffer,position) {
  const size=buffer.readUInt32BE(position);
  const end=position+4+size;
  if (!size || end>buffer.length) throw new Error('Invalid SSH key data');
  return {value:buffer.subarray(position+4,end),end};
}
function privateKey(input) {
  const key=normalized(input);
  const match=/^-----BEGIN OPENSSH PRIVATE KEY-----\n([A-Za-z0-9+\/=\n]+)\n-----END OPENSSH PRIVATE KEY-----$/.exec(key);
  if (!match || key.length>20000) throw new InputError('Paste an unencrypted OpenSSH private key, including the BEGIN and END lines.');
  const buffer=Buffer.from(match[1].replaceAll('\n',''),'base64');
  const magic=Buffer.from('openssh-key-v1\0');
  if (!buffer.subarray(0,magic.length).equals(magic)) throw new InputError('The OpenSSH private key could not be read.');
  try {
    const cipher=readSshString(buffer,magic.length);
    const kdf=readSshString(buffer,cipher.end);
    if (cipher.value.toString()!=='none' || kdf.value.toString()!=='none') {
      throw new InputError('Use an OpenSSH key without a passphrase for unattended collection.');
    }
    const length=buffer.readUInt32BE(kdf.end);
    const countAt=kdf.end+4+length;
    if (buffer.readUInt32BE(countAt)!==1) throw new Error('Invalid key count');
    const publicKey=readSshString(buffer,countAt+4);
    const body=readSshString(buffer,publicKey.end);
    if (body.end!==buffer.length || body.value.readUInt32BE(0)!==body.value.readUInt32BE(4)) throw new Error('Invalid key data');
  } catch(error) {
    if (error instanceof InputError) throw error;
    throw new InputError('The OpenSSH private key could not be read.');
  }
  return key+'\n';
}
const hostType=/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))$/;
function trustedHosts(input,router) {
  if (input.length>12000) throw new InputError('The verified SSH host key is too long.');
  const target=router.port===22?router.host:`[${router.host}]:${router.port}`;
  const keys=new Set();
  for (const line of normalized(input).split('\n')) {
    const parts=line.trim().split(/\s+/);
    if (!parts[0] || parts[0].startsWith('#')) continue;
    const index=hostType.test(parts[0])?0:1;
    const type=parts[index],blob=parts[index+1];
    try {
      if (!hostType.test(type ?? '') || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob ?? '')) throw new Error();
      const wire=Buffer.from(blob,'base64');
      const parsed=readSshString(wire,0);
      if (parsed.value.toString()!==type || parsed.end>=wire.length) throw new Error();
    } catch {
      throw new InputError('Paste a verified SSH public host key or a known_hosts entry for the router.');
    }
    keys.add(`${target} ${type} ${blob}`);
  }
  if (!keys.size) throw new InputError('Enter the router’s verified SSH host key.');
  return [...keys].join('\n')+'\n';
}
function probeFromForm(params,index) {
  const field=key=>trim(params,`probe_${index}_${key}`);
  return {label:field('label'),host:field('host'),method:field('method'),group:field('group'),
    port:field('port')||undefined,path:field('path')||'/',mac:field('mac'),enabled:field('enabled')==='1'};
}
function validProbes(targets) {
  try { return probeSettings(targets); } catch(error) { throw new InputError(error.message); }
}
function mergeProbes(params) {
  const ids=[...params.keys()].filter(key=>/^probe_\d{1,3}_label$/.test(key)).map(key=>key.split('_',3)[1]);
  if (ids.length>40 || new Set(ids).size!==ids.length) throw new InputError('Configure up to 40 probes.');
  const targets=[];
  for (const index of ids) {
    const target=probeFromForm(params,index);
    if (trim(params,`probe_${index}_delete`)==='1' || (!target.label && !target.host)) continue;
    targets.push(target);
  }
  return validProbes(targets);
}
function sshReady(r) {
  return Boolean(r.host && (r.useSshConfig || (existsSync(r.identity) && existsSync(r.knownHosts))));
}
export const routerReady=config=>sshReady(config.router);
export const firewallReady=config=>sshReady(config.firewall);
export class ConnectionSettings {
  constructor(store,config) {
    this.store=store;
    this.db=store.db;
    this.config=config;
    this.db.exec(`CREATE TABLE IF NOT EXISTS connection_settings(
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), config TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS firewall_connection(
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), config TEXT NOT NULL
    )`);
    this.restore();
    const firewall=this.readFirewall();
    if (firewall) this.config.firewall=firewallSettings({...this.config.firewall,...firewall.config,
      ...(firewall.credentialsId ? this.files(firewall.credentialsId) : {})});
  }
  readFirewall() {
    const row=this.db.prepare('SELECT config FROM firewall_connection WHERE singleton=1').get();
    return row ? JSON.parse(row.config) : undefined;
  }
  saveFirewall(params) {
    const old=this.config.firewall;
    const previous=this.readFirewall()?.credentialsId;
    const input={host:trim(params,'host'),port:trim(params,'port')||22,
      user:trim(params,'user')||'sentinel',name:trim(params,'name')||'pfSense',sudoReads:params.get('sudoReads')==='1'};
    let firewall;
    try { firewall=firewallSettings({...old,...input}); }
    catch(error) { throw new InputError(error.message); }
    const keyText=trim(params,'privateKey'),hostText=trim(params,'hostKey');
    if (!input.host && (keyText || hostText)) throw new InputError('Enter the pfSense host first.');
    if (input.host && !hostText && (input.host!==old.host || firewall.port!==old.port || !existsSync(old.knownHosts))) {
      throw new InputError('Enter a verified pfSense host key for this address and port.');
    }
    if (input.host && !keyText && !existsSync(old.identity)) throw new InputError('Paste the pfSense SSH private key.');
    let credentialsId=previous,created;
    try {
      if (keyText || hostText) {
        const key=keyText?privateKey(keyText):readFileSync(old.identity,'utf8');
        const hosts=hostText?trustedHosts(hostText,firewall):readFileSync(old.knownHosts,'utf8');
        credentialsId=randomUUID();
        created=this.files(credentialsId);
        this.writeCredentials(created,key,hosts);
        Object.assign(firewall,{identity:created.identity,knownHosts:created.knownHosts});
      }
      this.db.prepare('INSERT OR REPLACE INTO firewall_connection VALUES(1,?)')
        .run(JSON.stringify({config:{...input,port:firewall.port},credentialsId}));
    } catch(error) {
      if (created) {
        try { rmSync(created.dir,{recursive:true,force:true}); }
        catch { console.warn('An incomplete pfSense credentials directory could not be removed.'); }
      }
      if (['EACCES','EPERM','EROFS','ENOTDIR'].includes(error.code)) {
        throw new InputError('Cannot save pfSense credentials. Check that the credentials directory is writable.');
      }
      throw error;
    }
    this.config.firewall=firewall;
    if (created && previous) {
      try { rmSync(this.files(previous).dir,{recursive:true,force:true}); }
      catch { console.warn('An older pfSense credentials directory could not be removed.'); }
    }
  }
  files(id) {
    if (!generation.test(id)) throw new Error('Invalid credentials record');
    const dir=resolve(this.config.secretDir,'managed-'+id);
    return {dir,identity:join(dir,'router_key'),knownHosts:join(dir,'known_hosts')};
  }
  writeCredentials(paths,key,hosts) {
    mkdirSync(this.config.secretDir,{recursive:true,mode:0o700});
    if (process.platform!=='win32') chmodSync(this.config.secretDir,0o700);
    mkdirSync(paths.dir,{mode:0o700});
    writeFileSync(paths.identity,key,{flag:'wx',mode:0o600});
    writeFileSync(paths.knownHosts,hosts,{flag:'wx',mode:0o600});
  }
  read() {
    const row=this.db.prepare('SELECT config FROM connection_settings WHERE singleton=1').get();
    return row ? JSON.parse(row.config) : undefined;
  }
  restore() {
    const saved=this.read();
    if (!saved) return;
    const paths=saved.credentialsId?this.files(saved.credentialsId):{};
    this.config.router=routerSettings({...this.config.router,...saved.router,...paths});
    this.config.probes=probeSettings(saved.probes);
    if (saved.dnsServer!==undefined) this.config.dnsServer=dnsSettings(saved.dnsServer);
  }
  write(router,probes,credentialsId,dnsServer) {
    const {host,port,name,user,useSshConfig}=router;
    this.db.prepare('INSERT OR REPLACE INTO connection_settings VALUES(1,?)')
      .run(JSON.stringify({router:{host,port,name,user,useSshConfig},probes,credentialsId,dnsServer}));
  }
  replaceProbes(probes) {
    this.write(this.config.router,probes,this.read()?.credentialsId,this.config.dnsServer);
    this.config.probes=probes;
  }
  addProbe(params,mac) {
    const target=probeFromForm(params,0);
    if (mac!==undefined) target.mac=mac;
    if (this.config.probes.some(probe=>probe.label===target.label)) {
      throw new InputError('A probe with that label already exists. Choose a different label.');
    }
    if (this.config.probes.length>=40) throw new InputError('Configure up to 40 probes.');
    this.replaceProbes([...this.config.probes,...validProbes([target])]);
  }
  deleteProbe(label) {
    this.replaceProbes(this.config.probes.filter(probe=>probe.label!==label));
  }
  suspendProbe(label,suspended) {
    this.replaceProbes(this.config.probes.map(probe=>{
      if (probe.label!==label || Boolean(probe.suspended)===suspended) return probe;
      const target={...probe};
      if (suspended) target.suspended=true;
      else delete target.suspended;
      return target;
    }));
  }
  editProbe(label,params) {
    const probes=[...this.config.probes];
    const index=probes.findIndex(probe=>probe.label===label);
    if (index<0) throw new InputError('This probe is no longer configured.');
    const [replacement]=validProbes([probeFromForm(params,0)]);
    if (probes[index].suspended) replacement.suspended=true;
    if (replacement.label!==label && probes.some(probe=>probe.label===replacement.label)) {
      throw new InputError('A probe with that label already exists. Choose a different label.');
    }
    probes[index]=replacement;
    this.store.atomic(()=>{
      if (replacement.label!==label && !this.store.renameProbeHistory(label,replacement.label)) {
        throw new InputError('That label already has probe history. Choose a different label.');
      }
      this.write(this.config.router,probes,this.read()?.credentialsId,this.config.dnsServer);
    });
    this.config.probes=probes;
    return replacement.label;
  }
  save(params) {
    const previous=this.read();
    const old=this.config.router;
    const host=trim(params,'host');
    const keyText=trim(params,'routerKey');
    const hostText=trim(params,'hostKey');
    if (!host && (old.host || keyText || hostText)) throw new InputError('Enter the router host.');
    let router,dnsServer;
    try {
      router=routerSettings({...old,host,port:trim(params,'port') || 22,
        user:trim(params,'routerUser') || 'admin',name:trim(params,'routerName') || 'Main router',
        useSshConfig:old.useSshConfig && !keyText && !hostText});
      dnsServer=dnsSettings(params.has('dnsServer')?trim(params,'dnsServer'):this.config.dnsServer);
    } catch(error) { throw new InputError(error.message); }
    const probes=mergeProbes(params);
    const suspended=new Set(this.config.probes.filter(probe=>probe.suspended).map(probe=>probe.label));
    for (const probe of probes) if (suspended.has(probe.label)) probe.suspended=true;
    const changed=router.host!==old.host || router.port!==old.port;
    const sameCredentials=!keyText && !hostText;
    const keep=router.useSshConfig && !changed;
    if (host && !keep && !hostText && (changed || !existsSync(old.knownHosts))) {
      throw new InputError('Enter a verified SSH host key for this router. A different host or port needs a new entry.');
    }
    if (host && !keep && !keyText && !existsSync(old.identity)) throw new InputError('Paste the router SSH private key.');
    let credentialsId=previous?.credentialsId;
    let created;
    try {
      if (!sameCredentials) {
        const key=keyText ? privateKey(keyText) : readFileSync(old.identity,'utf8');
        const hosts=hostText ? trustedHosts(hostText,router) : readFileSync(old.knownHosts,'utf8');
        credentialsId=randomUUID();
        created=this.files(credentialsId);
        this.writeCredentials(created,key,hosts);
        Object.assign(router,{identity:created.identity,knownHosts:created.knownHosts,useSshConfig:false});
      }
      this.write(router,probes,credentialsId,dnsServer);
    } catch(error) {
      if (created) {
        try { rmSync(created.dir,{recursive:true,force:true}); }
        catch { console.warn('An incomplete credentials directory could not be removed.'); }
      }
      if (error instanceof InputError) throw error;
      if (['EACCES','EPERM','EROFS','ENOTDIR'].includes(error.code)) {
        throw new InputError('Cannot save credentials. Check that the credentials directory is writable by WiFi Sentinel.');
      }
      throw error;
    }
    this.config.router=router;
    this.config.probes=probes;
    this.config.dnsServer=dnsServer;
    if (created && previous?.credentialsId) {
      try { rmSync(this.files(previous.credentialsId).dir,{recursive:true,force:true}); }
      catch { console.warn('An older managed credentials directory could not be removed.'); }
    }
  }
}
