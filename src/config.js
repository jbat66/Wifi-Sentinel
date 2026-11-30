import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { isIPv4 } from 'node:net';

export const macPattern = /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/i;
const hostname = /^[a-z\d][a-z\d.-]{0,252}$/i;
const text = (value, name, length = 120) => {
  if (typeof value !== 'string' || value.length > length || /[\x00-\x1f\x7f]/.test(value)) {
    throw new Error(`Invalid ${name}`);
  }
  return value;
};
function number(value, fallback, min, max, name) {
  const result = Number(value ?? fallback);
  if (!Number.isFinite(result) || result < min || result > max) throw new Error(`Invalid ${name}`);
  return result;
}
export const lanAddress = address => {
  if (typeof address!=='string' || !isIPv4(address)) return false;
  const [a, b, c] = address.split('.').map(Number);
  return a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31)
    || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254 && c > 0 && c < 255);
};
export function dnsSettings(address='') {
  if (address && !lanAddress(address)) throw new Error('DNS server must be a private IPv4 address.');
  return address;
}
export function routerSettings(r = {}) {
  const router = {
    host: (r.host ?? '').toLowerCase(), user: r.user ?? 'admin',
    port: number(r.port, 22, 1, 65535, 'SSH port'), useSshConfig: r.useSshConfig === true,
    identity: r.identity ?? '/run/ssh/router_key', knownHosts: r.knownHosts ?? '/run/ssh/known_hosts',
    bss: r.bss ?? ['wl0', 'wl0.1', 'wl0.2', 'wl0.4', 'wl1', 'wl1.1', 'wl1.2'],
    name: text(r.name ?? 'Main router', 'router name'),
  };
  if ((router.host && !hostname.test(router.host)) || !hostname.test(router.user)
    || !Number.isInteger(router.port) || !Array.isArray(router.bss) || !router.bss.length
    || router.bss.length > 20 || !router.bss.every(i => typeof i === 'string' && /^wl[01](?:\.\d{1,2})?$/.test(i))) {
    throw new Error('Invalid router configuration');
  }
  router.bss = [...new Set(router.bss)];
  for (const id of ['identity', 'knownHosts']) text(router[id], id, 500);
  return router;
}
export function firewallSettings(f = {}) {
  const host=f.host ?? '';
  if (host && !lanAddress(host)) throw new Error('pfSense host must be a private IPv4 address.');
  const {user,port,identity,knownHosts}=routerSettings({host,user:f.user ?? 'sentinel',port:f.port,
    identity:f.identity ?? '/run/ssh/pfsense_key',knownHosts:f.knownHosts ?? '/run/ssh/pfsense_known_hosts'});
  const name=text(f.name ?? 'pfSense','firewall name');
  return {host,user,port,name,identity,knownHosts,sudoReads:f.sudoReads===true};
}

export function probeSettings(entries = []) {
  if (!Array.isArray(entries) || entries.length > 40) throw new Error('Configure up to 40 probes with unique labels');
  const probes = entries.map(p => {
    const label = text(p.label, 'probe label', 60);
    const method = p.method;
    if (!label.trim() || !lanAddress(p.host) || !['icmp','tcp','http','https','rtsp'].includes(method)) {
      throw new Error('Probe targets require a label, a supported method and a literal private IPv4 address');
    }
    const port = method==='icmp' ? undefined : number(p.port, ({http:80, https:443, rtsp:554})[method], 1, 65535, 'probe port');
    const path = text(p.path ?? '/', 'probe path', 300);
    if ((method !== 'icmp' && !Number.isInteger(port)) || !/^\/[A-Za-z0-9/._~?&=:%+\-]*$/.test(path)
      || path.startsWith('//')) throw new Error('Invalid probe port or path');
    const group = p.group ?? 'other';
    if (!['wired','wireless','other'].includes(group)) throw new Error('Invalid probe group');
    const mac = p.mac ? text(p.mac, 'probe MAC').toUpperCase() : '';
    if (mac && !macPattern.test(mac)) throw new Error('Invalid probe MAC');
    return { label, method, host: p.host, port, path, mac, group, enabled: p.enabled !== false,
      ...(p.suspended===true?{suspended:true}:{}) };
  });
  if (new Set(probes.map(p => p.label)).size !== probes.length) throw new Error('Configure up to 40 probes with unique labels');
  return probes;
}

export function settings(input = {}, env = {}) {
  const mode = env.SENTINEL_MODE ?? input.mode ?? 'demo';
  if (!['demo', 'live'].includes(mode)) throw new Error('Invalid mode');
  const zone = env.TZ ?? input.timezone ?? 'America/Denver';
  new Intl.DateTimeFormat('en-US', { timeZone: zone }).format();
  const bind = env.SENTINEL_BIND ?? input.bind ?? '127.0.0.1';
  const port = number(env.SENTINEL_PORT ?? input.port, 8080, 1, 65535, 'port');
  if (!Number.isInteger(port)) throw new Error('Invalid port');
  const router = routerSettings(input.router);
  const database = env.SENTINEL_DATABASE ?? input.database ?? 'data/sentinel.sqlite';
  const secretDir = env.SENTINEL_SECRETS_DIR ?? input.secretDir ?? join(dirname(database),'wifi-sentinel-secrets');
  const legacyPasswordFile = env.SENTINEL_PASSWORD_FILE ?? input.passwordFile ?? join(secretDir,'web_password');
  const intervals = Object.fromEntries(Object.entries({
    radio: 10, client: 30, system: 30, mesh: 30, log: 30, probe: 30,
  }).map(([key, fallback]) => [key, 1000 * number(input.intervals?.[key], fallback, 5, 3600, key)]));
  const retention = Object.fromEntries(Object.entries({raw: 7, minute: 30, fiveMinute: 90, hour: 365})
    .map(([key, fallback]) => [key, 86400 * number(input.retention?.[key], fallback, 1, 3650, key)]));
  if (!(retention.raw <= retention.minute && retention.minute <= retention.fiveMinute
    && retention.fiveMinute <= retention.hour)) throw new Error('Retention tiers must be ordered');
  const thresholds = Object.fromEntries(Object.entries({
    busy: [75, 0, 100], weak: [-72, -110, -20], retry: [0.25, 0.01, 10],
    cpu: [85, 0, 100], memory: [85, 0, 100], latency: [80, 1, 10000],
    loss: [10, 0, 100], roam: [3, 1, 100], sustained: [3, 2, 20],
    backhaulMbps: [90, 0.1, 10000], backhaulRssi: [-72, -110, -20],
  }).map(([key, [fallback, min, max]]) => [key, number(input.thresholds?.[key], fallback, min, max, key)]));
  const probes = probeSettings(input.probes);
  const devices = (input.devices ?? []).map(d => {
    if (!macPattern.test(d.mac ?? '')) throw new Error('Invalid device MAC');
    return Object.fromEntries(['mac','name','type','location','priority','notes'].map(k => [
      k, k === 'mac' ? d.mac.toUpperCase() : text(d[k] ?? '', `device ${k}`, k === 'notes' ? 1000 : 120),
    ]));
  });
  const apNames = new Map(Object.entries(input.apNames ?? {}).map(([id, label]) =>
    [text(id, 'access point ID').toUpperCase(), text(label, 'access point name')]));
  const legacyUser=text(env.SENTINEL_USER ?? input.user ?? 'sentinel','web user',64);
  return { mode, zone, bind, port, database, secretDir, legacyPasswordFile, legacyUser,
    secureCookies: env.SENTINEL_SECURE_COOKIES==='true' || input.secureCookies===true,
    router, firewall:firewallSettings(input.firewall), intervals, retention, thresholds, probes, devices, apNames,dnsServer:dnsSettings(input.dnsServer),
    before: 60 * number(input.incidents?.beforeMinutes, 15, 1, 1440, 'incident context before'),
    after: 60 * number(input.incidents?.afterMinutes, 15, 1, 1440, 'incident context after'),
    baseline: 60 * number(input.incidents?.baselineMinutes, 60, 5, 1440, 'incident baseline'),
    rawLimit: number(input.rawLimit, 256 * 1024, 0, 2 * 1024 * 1024, 'raw capture size'),
  };
}
export function loadSettings(env = process.env) {
  let supplied={};
  if (env.SENTINEL_CONFIG) {
    try { supplied=JSON.parse(readFileSync(env.SENTINEL_CONFIG,'utf8')); }
    catch(error) { if (error.code!=='ENOENT') throw error; }
  }
  return settings(supplied,env);
}
