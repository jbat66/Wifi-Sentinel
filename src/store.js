import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { defined, epoch, parseJson } from './metrics.js';
import { dnsIdentity } from './dns.js';

const seconds = [60, 300, 3600];
const unpack = row => ({
  ...row, values: parseJson(row.values_json), meta: parseJson(row.meta_json),
});
const eventQuery = `SELECT ts,type,subject,ap,band,detail FROM events`;
const sampleQuery = `SELECT ts,kind,subject,ap,band,values_json,meta_json FROM samples`;

export class Store {
  constructor(path) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA busy_timeout=5000;
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=NORMAL;
      CREATE TABLE IF NOT EXISTS samples(
        ts INTEGER, kind TEXT, subject TEXT, ap TEXT, band TEXT,
        values_json TEXT NOT NULL, meta_json TEXT NOT NULL,
        PRIMARY KEY(ts,kind,subject,ap,band)
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS samples_subject ON samples(kind,subject,ts);
      CREATE TABLE IF NOT EXISTS current_samples AS SELECT * FROM samples WHERE 0;
      CREATE UNIQUE INDEX IF NOT EXISTS current_identity ON current_samples(kind,subject,ap,band);
      CREATE TABLE IF NOT EXISTS events(
        id TEXT PRIMARY KEY, ts INTEGER, type TEXT, subject TEXT, ap TEXT, band TEXT, detail TEXT
      );
      CREATE INDEX IF NOT EXISTS events_time ON events(ts);
      CREATE INDEX IF NOT EXISTS events_subject ON events(subject,ts);
      CREATE TABLE IF NOT EXISTS raw_captures(ts INTEGER, source TEXT, payload TEXT, PRIMARY KEY(ts,source));
      CREATE TABLE IF NOT EXISTS collection(source TEXT PRIMARY KEY, attempted INTEGER, succeeded INTEGER, error TEXT);
      CREATE TABLE IF NOT EXISTS rollup(
        resolution INTEGER, ts INTEGER, kind TEXT, subject TEXT, ap TEXT, band TEXT, stats TEXT,
        PRIMARY KEY(resolution,ts,kind,subject,ap,band)
      ) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS rollup_subject ON rollup(kind,subject,resolution,ts);
      CREATE TABLE IF NOT EXISTS progress(resolution INTEGER PRIMARY KEY, until INTEGER);
      CREATE TABLE IF NOT EXISTS incidents(
        id INTEGER PRIMARY KEY, reported INTEGER NOT NULL, start INTEGER NOT NULL, end INTEGER,
        before_s INTEGER NOT NULL, after_s INTEGER NOT NULL, baseline_s INTEGER NOT NULL,
        description TEXT NOT NULL DEFAULT '', band TEXT NOT NULL DEFAULT 'Unknown',
        severity TEXT NOT NULL DEFAULT 'Unspecified', symptoms TEXT NOT NULL DEFAULT '[]',
        devices TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS protection(
        incident_id INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
        start INTEGER NOT NULL, end INTEGER
      );
      CREATE TABLE IF NOT EXISTS devices(
        mac TEXT PRIMARY KEY, name TEXT, type TEXT, location TEXT, priority TEXT, notes TEXT
      );
      CREATE TABLE IF NOT EXISTS ignored_observations(
        id TEXT PRIMARY KEY, ignored_at INTEGER NOT NULL, observation TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ignored_clients(
        mac TEXT PRIMARY KEY, ignored_at INTEGER NOT NULL, observations TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS client_dns(
        mac TEXT, address TEXT, resolver TEXT NOT NULL, hostname TEXT NOT NULL, checked INTEGER NOT NULL,
        PRIMARY KEY(mac,address)
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS firewall_arp(
        mac TEXT PRIMARY KEY, ip TEXT NOT NULL, iface TEXT NOT NULL, checked INTEGER NOT NULL, firewall TEXT NOT NULL
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS firewall_dhcp(
        firewall TEXT NOT NULL, source TEXT NOT NULL, checked INTEGER NOT NULL, backend TEXT NOT NULL, data TEXT NOT NULL,
        PRIMARY KEY(firewall,source)
      ) WITHOUT ROWID;
      PRAGMA foreign_keys=ON;
    `);
    this.insert = this.db.prepare(`INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?)`);
    this.setCurrent = this.db.prepare(`
      INSERT INTO current_samples VALUES(?,?,?,?,?,?,?)
      ON CONFLICT(kind,subject,ap,band) DO UPDATE SET ts=excluded.ts,
        values_json=excluded.values_json,meta_json=excluded.meta_json WHERE excluded.ts>=current_samples.ts
    `);
    this.insertEvent = this.db.prepare('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?)');
  }
  atomic(operation) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const value = operation();
      this.db.exec('COMMIT');
      return value;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }
  record(samples, events = [], capture = undefined) {
    this.atomic(() => {
      for (const s of samples) {
        const args = [s.ts, s.kind, s.subject, s.ap ?? '', s.band ?? '',
          JSON.stringify(defined(s.values)), JSON.stringify(s.meta ?? {})];
        this.insert.run(...args);
        this.setCurrent.run(...args);
      }
      for (const e of events) this.insertEvent.run(e.id, e.ts, e.type, e.subject ?? '', e.ap ?? '', e.band ?? '', e.detail);
      if (capture) this.db.prepare('INSERT OR REPLACE INTO raw_captures VALUES(?,?,?)')
        .run(capture.ts, capture.source, capture.payload);
    });
  }
  status(source, ts, error = '') {
    this.db.prepare(`INSERT INTO collection VALUES(?,?,?,?)
      ON CONFLICT(source) DO UPDATE SET attempted=excluded.attempted,error=excluded.error,
      succeeded=coalesce(excluded.succeeded,collection.succeeded)`).run(source, ts, error ? null : ts, error);
  }
  collection() {
    return this.db.prepare('SELECT * FROM collection ORDER BY source').all();
  }
  recent(kind, since = 0, subject = '') {
    return this.db.prepare(`SELECT * FROM current_samples WHERE kind=? AND ts>=?
      ${subject ? 'AND subject=?' : ''} ORDER BY ts DESC`)
      .all(kind, since, ...(subject ? [subject] : [])).map(unpack);
  }
  renameProbeHistory(oldLabel,newLabel) {
    const tables=['samples','current_samples','rollup'];
    if (tables.some(table=>this.db.prepare(`SELECT 1 FROM ${table} WHERE kind='probe' AND subject=? LIMIT 1`).get(newLabel))) {
      return false;
    }
    for (const table of tables) {
      this.db.prepare(`UPDATE ${table} SET subject=? WHERE kind='probe' AND subject=?`).run(newLabel,oldLabel);
    }
    return true;
  }
  subjects(kind, from, to) {
    return this.db.prepare('SELECT DISTINCT subject,ap,band FROM current_samples WHERE kind=? AND ts>=? UNION SELECT DISTINCT subject,ap,band FROM rollup WHERE kind=? AND ts BETWEEN ? AND ?')
      .all(kind, from, kind, from, to);
  }
  latestDevices() {
    return this.db.prepare(`SELECT c.* FROM current_samples c
      WHERE c.kind='client' AND NOT EXISTS (SELECT 1 FROM current_samples n
        WHERE n.kind='client' AND n.subject=c.subject AND (n.ts>c.ts OR
          (n.ts=c.ts AND (n.ap>c.ap OR (n.ap=c.ap AND n.band>c.band))))) ORDER BY c.subject`).all().map(unpack);
  }
  dnsNames(resolver) {
    return new Map(this.db.prepare('SELECT * FROM client_dns WHERE resolver=?').all(resolver)
      .map(row=>[dnsIdentity(row.mac,row.address),row]));
  }
  saveFirewallArp(firewall,entries,checked) {
    const byMac=Map.groupBy(entries,row=>row.mac);
    const byIp=Map.groupBy(entries,row=>row.ip);
    this.atomic(()=>{
      this.db.exec('DELETE FROM firewall_arp');
      const save=this.db.prepare('INSERT INTO firewall_arp VALUES(?,?,?,?,?)');
      for (const [mac,rows] of byMac) {
        if (new Set(rows.map(r=>r.ip)).size!==1) continue;
        const {ip,iface}=rows[0];
        if (byIp.get(ip).some(r=>r.mac!==mac)) continue;
        save.run(mac,ip,iface,checked,firewall);
      }
    });
  }
  firewallArp(firewall,now=epoch()) {
    return new Map(this.db.prepare('SELECT mac,ip,iface,checked FROM firewall_arp WHERE firewall=? AND checked>=?').all(firewall,now-150)
      .map(row=>[row.mac,{...row,source:'pfSense ARP'}]));
  }
  saveFirewallDhcp(firewall,sources,known,checked) {
    const save=this.db.prepare('INSERT OR REPLACE INTO firewall_dhcp VALUES(?,?,?,?,?)');
    this.atomic(()=>{
      for (const [source,result] of Object.entries(sources)) {
        if (!result.issue) save.run(firewall,source,checked,result.backend,
          JSON.stringify(result.rows.filter(row=>known.has(row.mac))));
      }
    });
  }
  firewallDhcp(firewall,now=epoch()) {
    const data={leases:new Map(),reservations:new Map()};
    for (const snapshot of this.db.prepare('SELECT * FROM firewall_dhcp WHERE firewall=? AND checked>=?').all(firewall,now-600)) {
      const current=parseJson(snapshot.data,[]).filter(row=>snapshot.source!=='leases'||row.end>now);
      data[snapshot.source]=Map.groupBy(current.map(row=>({...row,backend:snapshot.backend,checked:snapshot.checked})),row=>row.mac);
    }
    return data;
  }
  saveDns(resolver,results,ts=epoch()) {
    const write=this.db.prepare('INSERT OR REPLACE INTO client_dns VALUES(?,?,?,?,?)');
    this.atomic(()=>{for (const row of results) write.run(row.mac,row.address,resolver,row.hostname,ts);});
  }
  eventList(from, to, limit = 200, subject = '') {
    return this.db.prepare(`${eventQuery} WHERE ts BETWEEN ? AND ? ${subject ? 'AND subject=?' : ''}
      ORDER BY ts DESC LIMIT ?`).all(from, to, ...(subject ? [subject] : []), limit);
  }
  captures(from, to) {
    return this.db.prepare('SELECT * FROM raw_captures WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 70').all(from, to);
  }
  raw(from, to, kind, subject, limit = 250000) {
    return this.db.prepare(`${sampleQuery} WHERE ts BETWEEN ? AND ?
      ${kind ? 'AND kind=?' : ''} ${subject ? 'AND subject=?' : ''}
      ORDER BY ts,kind,subject LIMIT ?`).all(from, to, ...(kind ? [kind] : []),
      ...(subject ? [subject] : []), limit).map(unpack);
  }
  *exportSamples(from, to) {
    for (const row of this.db.prepare(`${sampleQuery} WHERE ts BETWEEN ? AND ? ORDER BY ts`).iterate(from, to)) {
      const { values_json, meta_json, ...sample } = unpack(row);
      yield sample;
    }
    for (const row of this.db.prepare(`SELECT * FROM rollup WHERE ts BETWEEN ? AND ? ORDER BY resolution,ts`).iterate(from, to)) {
      const { stats, ...sample } = row;
      yield { ...sample, stats: parseJson(stats) };
    }
  }
  summary(kind, metric, from, to, subject = '', ap = '', band = '', normalOnly = false, incidentId = 0) {
    const path = `$.${metric}`;
    return this.db.prepare(`SELECT subject,ap,band,avg(json_extract(values_json,?)) AS avg,
      count(json_extract(values_json,?)) AS n, min(json_extract(values_json,?)) AS min,
      max(json_extract(values_json,?)) AS max FROM samples WHERE kind=? AND ts>=? AND ts<?
      ${subject ? 'AND subject=?' : ''} ${ap ? 'AND ap=?' : ''} ${band ? 'AND band=?' : ''}
      ${normalOnly ? 'AND NOT EXISTS(SELECT 1 FROM incidents i WHERE i.id<>? AND samples.ts>=i.start AND samples.ts<=coalesce(i.end,?))' : ''}
      GROUP BY subject,ap,band HAVING n>0`)
      .all(path,path,path,path,kind,from,to,...[subject,ap,band].filter(Boolean),...(normalOnly ? [incidentId,epoch()] : []));
  }
  *incidentSamples(from,to,baselineEnd,incidentId,now) {
    // Use the timestamp range on the samples primary key instead of scanning each measurement separately.
    const query=this.db.prepare(`SELECT ts,kind,subject,ap,band,values_json FROM samples NOT INDEXED
      WHERE ts>=? AND ts<? AND (ts>=? OR NOT EXISTS(
        SELECT 1 FROM incidents i WHERE i.id<>? AND samples.ts>=i.start AND samples.ts<=coalesce(i.end,?)
      )) ORDER BY ts`);
    for (const {values_json,...row} of query.iterate(from,to,baselineEnd,incidentId,now)) {
      yield {...row,values:parseJson(values_json)};
    }
  }
  series(kind, metric, from, to, filters, retention, useRaw = false, now = epoch()) {
    const {subject = '', ap = '', band = ''} = filters;
    const conditions = `${subject ? 'AND subject=?' : ''} ${ap ? 'AND ap=?' : ''} ${band ? 'AND band=?' : ''}`;
    const identity = [subject,ap,band].filter(Boolean);
    const rawPath = `$.${metric}`;
    const bucket = Math.max(1, Math.ceil((to - from) / 260));
    const segments = [];
    const recentSince = useRaw ? from : Math.ceil((now-retention.raw)/300)*300;
    const rawStart = Math.max(from, recentSince);
    if (rawStart <= to) {
      segments.push(...this.db.prepare(`SELECT CAST(ts/? AS INTEGER)*? AS x,subject,ap,band,sum(json_extract(values_json,?)) AS total,
        count(json_extract(values_json,?)) AS n,min(json_extract(values_json,?)) AS lo,
        max(json_extract(values_json,?)) AS hi FROM samples WHERE kind=? AND ts BETWEEN ? AND ?
        ${conditions} GROUP BY x,subject,ap,band HAVING n>0`)
        .all(bucket,bucket,rawPath,rawPath,rawPath,rawPath,kind,rawStart,to,...identity));
    }
    if (!useRaw) {
      const boundaries = [
        Math.ceil((now-retention.hour)/3600)*3600, Math.ceil((now-retention.fiveMinute)/3600)*3600,
        Math.ceil((now-retention.minute)/300)*300, recentSince,
      ];
      for (const [index, step] of [3600,300,60].entries()) {
        const left = Math.max(from-step+1, boundaries[index]);
        const right = Math.min(to, boundaries[index+1]-1);
        if (left > right) continue;
        const stride = Math.max(step, bucket);
        segments.push(...this.db.prepare(`SELECT CAST(ts/? AS INTEGER)*? AS x,subject,ap,band,
          sum(json_extract(stats,?)) AS total,sum(json_extract(stats,?)) AS n,
          min(json_extract(stats,?)) AS lo,max(json_extract(stats,?)) AS hi
          FROM rollup WHERE resolution=? AND kind=? AND ts BETWEEN ? AND ? ${conditions}
          GROUP BY x,subject,ap,band HAVING n>0`)
          .all(stride,stride,`${rawPath}[0]`,`${rawPath}[1]`,`${rawPath}[2]`,`${rawPath}[3]`,step,kind,left,right,...identity));
      }
    }
    return segments.map(row => ({...row,x:Math.max(from,row.x), y:row.total/row.n}))
      .sort((a,b) => a.x-b.x);
  }
  protect(id, row) {
    const left = row.start - row.before_s - row.baseline_s;
    const right = row.end === null ? null : row.end + row.after_s;
    this.db.prepare(`INSERT INTO protection VALUES(?,?,?) ON CONFLICT(incident_id) DO UPDATE SET
      start=min(start,excluded.start),end=CASE WHEN excluded.end IS NULL THEN NULL
        WHEN protection.end IS NULL THEN excluded.end ELSE max(protection.end,excluded.end) END`)
      .run(id,left,right);
  }
  report(ts, settings) {
    return this.atomic(() => {
      const result = this.db.prepare(`INSERT INTO incidents(reported,start,before_s,after_s,baseline_s)
        VALUES(?,?,?,?,?)`).run(ts,ts,settings.before,settings.after,settings.baseline);
      const id = result.lastInsertRowid;
      this.protect(id,this.incident(id));
      return id;
    });
  }
  updateIncident(id, fields) {
    return this.atomic(() => {
      this.db.prepare(`UPDATE incidents SET start=?,end=?,description=?,band=?,severity=?,symptoms=?,devices=?,notes=?
        WHERE id=?`).run(fields.start,fields.end,fields.description,fields.band,fields.severity,
        JSON.stringify(fields.symptoms),JSON.stringify(fields.devices),fields.notes,id);
      this.protect(id,this.incident(id));
    });
  }
  incident(id) {
    const row = this.db.prepare('SELECT * FROM incidents WHERE id=?').get(id);
    return row && {...row, symptoms:parseJson(row.symptoms,[]), devices:parseJson(row.devices,[])};
  }
  incidents(from = 0, to = Number.MAX_SAFE_INTEGER) {
    return this.db.prepare(`SELECT * FROM incidents WHERE start<=? AND coalesce(end,?)>=?
      ORDER BY start DESC LIMIT 300`).all(to,epoch(),from);
  }
  deleteIncident(id) {
    this.db.prepare('DELETE FROM incidents WHERE id=?').run(id);
  }
  addDevice(d, overwrite = false) {
    this.db.prepare(`${overwrite ? 'INSERT OR REPLACE' : 'INSERT OR IGNORE'} INTO devices VALUES(?,?,?,?,?,?)`)
      .run(d.mac,d.name,d.type,d.location,d.priority,d.notes);
  }
  devices() {
    return new Map(this.db.prepare('SELECT * FROM devices ORDER BY mac').all().map(row => [row.mac,row]));
  }
  ignoredObservations() {
    return new Map(this.db.prepare('SELECT id,observation FROM ignored_observations ORDER BY ignored_at DESC,id').all()
      .map(row=>[row.id,parseJson(row.observation)]));
  }
  ignoreObservation(observation) {
    this.db.prepare('INSERT OR IGNORE INTO ignored_observations VALUES(?,?,?)')
      .run(observation.id,epoch(),JSON.stringify(observation));
  }
  restoreObservation(id) {
    this.db.prepare('DELETE FROM ignored_observations WHERE id=?').run(id);
  }
  ignoredClients() {
    return new Map(this.db.prepare('SELECT mac,ignored_at,observations FROM ignored_clients ORDER BY ignored_at DESC,mac').all()
      .map(row=>[row.mac,{at:row.ignored_at,observations:parseJson(row.observations,[])}]));
  }
  ignoreClient(mac,observations) {
    this.db.prepare('INSERT OR IGNORE INTO ignored_clients VALUES(?,?,?)').run(mac,epoch(),JSON.stringify(observations));
  }
  restoreClient(mac) {
    this.atomic(()=>{
      this.db.prepare('DELETE FROM ignored_clients WHERE mac=?').run(mac);
      this.db.prepare(`DELETE FROM ignored_observations WHERE json_extract(observation,'$.clientMac')=?
        OR (json_extract(observation,'$.kind')='client' AND json_extract(observation,'$.subject')=?)`).run(mac,mac);
    });
  }
  knowsClient(mac) {
    return Boolean(this.db.prepare(`SELECT 1 FROM devices WHERE mac=?
      UNION ALL SELECT 1 FROM current_samples WHERE kind='client' AND subject=? LIMIT 1`).get(mac,mac));
  }
  rollups(now) {
    for (const [index, step] of seconds.entries()) {
      const previous = seconds[index-1];
      const source = index ? 'rollup' : 'samples';
      const min = index
        ? this.db.prepare('SELECT min(ts) AS ts FROM rollup WHERE resolution=?').get(previous).ts
        : this.db.prepare('SELECT min(ts) AS ts FROM samples').get().ts;
      if (min === null) continue;
      const lower = this.db.prepare('SELECT until FROM progress WHERE resolution=?').get(step)?.until
        ?? Math.floor(min/step)*step;
      const available = index
        ? this.db.prepare('SELECT until FROM progress WHERE resolution=?').get(previous)?.until
        : now-180;
      const upper = Math.min(lower+21600, Math.floor(available/step)*step);
      if (!(upper > lower)) continue;
      const value = index ? 'json_extract(j.value,\'$[0]\')' : 'j.value';
      const count = index ? 'sum(json_extract(j.value,\'$[1]\'))' : 'count(*)';
      const minValue = index ? 'json_extract(j.value,\'$[2]\')' : 'j.value';
      const maxValue = index ? 'json_extract(j.value,\'$[3]\')' : 'j.value';
      this.atomic(() => {
        this.db.prepare(`INSERT OR REPLACE INTO rollup
          SELECT ?,bucket,kind,subject,ap,band,json_group_object(metric,json_array(total,n,lo,hi))
          FROM (SELECT CAST(s.ts/? AS INTEGER)*? AS bucket,s.kind,s.subject,s.ap,s.band,j.key AS metric,
            sum(${value}) AS total,${count} AS n,min(${minValue}) AS lo,max(${maxValue}) AS hi
            FROM ${source} s,json_each(${index ? 's.stats' : 's.values_json'}) j
            WHERE s.ts>=? AND s.ts<? ${index ? 'AND s.resolution=?' : ''}
            GROUP BY bucket,s.kind,s.subject,s.ap,s.band,j.key)
          GROUP BY bucket,kind,subject,ap,band`).run(step,step,step,lower,upper,...(index ? [previous] : []));
        this.db.prepare('INSERT OR REPLACE INTO progress VALUES(?,?)').run(step,upper);
      });
    }
  }
  maintain(config, now = epoch()) {
    this.rollups(now);
    const bounds = new Map(this.db.prepare('SELECT * FROM progress').all().map(row => [row.resolution,row.until]));
    const retention = config.retention;
    this.atomic(() => {
      this.db.prepare('DELETE FROM client_dns WHERE checked<?').run(now-30*86400);
      this.db.prepare(`DELETE FROM samples WHERE (ts,kind,subject,ap,band) IN
        (SELECT ts,kind,subject,ap,band FROM samples s WHERE s.ts<?
          AND NOT EXISTS(SELECT 1 FROM protection p WHERE s.ts>=p.start AND (p.end IS NULL OR s.ts<=p.end))
          ORDER BY ts LIMIT 50000)`).run(Math.min(now-retention.raw,bounds.get(60) ?? 0));
      for (const [step, age] of [[60,retention.minute],[300,retention.fiveMinute],[3600,retention.hour]]) {
        this.db.prepare(`DELETE FROM rollup WHERE (resolution,ts,kind,subject,ap,band) IN
          (SELECT resolution,ts,kind,subject,ap,band FROM rollup WHERE resolution=? AND ts<?
            ORDER BY ts LIMIT 50000)`).run(step,Math.min(now-age,step===3600 ? now : bounds.get(step===60 ? 300 : 3600) ?? 0));
      }
      for (const table of ['raw_captures','events']) {
        const cutoff = now - (table === 'events' ? retention.hour : retention.raw);
        this.db.prepare(`DELETE FROM ${table} AS s WHERE ts<?
          AND NOT EXISTS(SELECT 1 FROM protection p WHERE s.ts>=p.start AND (p.end IS NULL OR s.ts<=p.end))`).run(cutoff);
      }
    });
    this.db.exec('PRAGMA optimize; PRAGMA wal_checkpoint(PASSIVE)');
  }
  close() { this.db.close(); }
}
