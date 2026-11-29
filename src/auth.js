import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { promisify } from 'node:util';

const stretch = promisify(scrypt);
const random = () => randomBytes(32).toString('hex');
const hash = value => createHash('sha256').update(value).digest();
const cookiePattern = /^[0-9a-f]{64}$/;
const clock = () => Math.floor(Date.now()/1000);
const life = 12*3600;

export const equal = (a,b) => timingSafeEqual(hash(a),hash(b));
export class InputError extends Error {}
export class RateLimit extends Error {}
function cookie(req,name) {
  return (req.headers.cookie ?? '').match(new RegExp(`(?:^|;\\s*)${name}=([a-f0-9]{64})(?:;|$)`))?.[1] ?? '';
}
function setCookie(res,name,value,age,secure) {
  const previous=res.getHeader('Set-Cookie') ?? [];
  res.setHeader('Set-Cookie',[...previous,
    `${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; SameSite=Lax${secure?'; Secure':''}`]);
}

export class Auth {
  constructor(store,config) {
    this.db=store.db;
    this.secure=config.secureCookies;
    this.db.exec(`CREATE TABLE IF NOT EXISTS admin(
      singleton INTEGER PRIMARY KEY CHECK(singleton=1), username TEXT NOT NULL,
      salt TEXT NOT NULL, password_hash TEXT NOT NULL
    )`);
    this.sessions=new Map();
    this.attempts=new Map();
    this.active=0;
    this.dummySalt=random();
  }
  admin() {
    return this.db.prepare('SELECT username,salt,password_hash FROM admin WHERE singleton=1').get();
  }
  async create(username,password,confirm,migrating=false) {
    if (this.admin()) return false;
    if (!username || username.length>64 || /[\x00-\x1f\x7f]/.test(username)) {
      throw new InputError('Enter a username between 1 and 64 characters.');
    }
    if ((!migrating && password.length<12) || !password || Buffer.byteLength(password)>1024 || password!==confirm) {
      throw new InputError('Use a password of at least 12 characters and enter it twice.');
    }
    if (this.active>=4) throw new RateLimit('Too many attempts. Try again shortly.');
    const salt=random();
    this.active++;
    try {
      const passwordHash=(await stretch(password,salt,64)).toString('hex');
      return this.db.prepare('INSERT OR IGNORE INTO admin VALUES(1,?,?,?)')
        .run(username,salt,passwordHash).changes===1;
    } finally { this.active--; }
  }
  async migrate(config) {
    if (this.admin()) return;
    let password;
    try { password=readFileSync(config.legacyPasswordFile,'utf8').trimEnd(); }
    catch(error) {
      if (error.code!=='ENOENT') throw new Error('The previous dashboard password file could not be read.');
      return;
    }
    if (password) await this.create(config.legacyUser,password,password,true);
  }
  session(req) {
    const id=cookie(req,'sentinel_session');
    if (!id) return undefined;
    const key=hash(id).toString('hex');
    const current=this.sessions.get(key);
    if (!current || current.expires<=clock()) {
      this.sessions.delete(key);
      return undefined;
    }
    return {...current,key};
  }
  csrfFor(req,res,session) {
    if (session) return session.csrf;
    const token=cookie(req,'sentinel_form') || random();
    setCookie(res,'sentinel_form',token,1800,this.secure);
    return token;
  }
  validCsrf(req,token,session) {
    const expected=session?.csrf ?? cookie(req,'sentinel_form');
    return cookiePattern.test(token) && Boolean(expected) && equal(token,expected);
  }
  allowAttempt(req) {
    const now=clock();
    const ip=req.socket.remoteAddress ?? 'local';
    for (const [key,value] of this.attempts) if (value.until<=now) this.attempts.delete(key);
    const entry=this.attempts.get(ip) ?? {count:0,until:now+60};
    if (entry.count>=8 || this.active>=4 || (this.attempts.size>=1000 && !this.attempts.has(ip))) {
      throw new RateLimit('Too many attempts. Try again in a minute.');
    }
    entry.count++;
    this.attempts.set(ip,entry);
    return ip;
  }
  async signIn(req,res,username,password) {
    const ip=this.allowAttempt(req);
    const user=this.admin();
    if (Buffer.byteLength(password)>1024 || username.length>64) return false;
    this.active++;
    try {
      const derived=(await stretch(password,user?.salt ?? this.dummySalt,64)).toString('hex');
      if (!user || !equal(user.username,username) || !equal(user.password_hash,derived)) return false;
      this.attempts.delete(ip);
      const now=clock();
      for (const [key,session] of this.sessions) if (session.expires<=now) this.sessions.delete(key);
      if (this.sessions.size>=128) this.sessions.delete(this.sessions.keys().next().value);
      const existing=this.session(req);
      if (existing) this.sessions.delete(existing.key);
      const id=random();
      this.sessions.set(hash(id).toString('hex'),{username:user.username,csrf:random(),expires:now+life});
      setCookie(res,'sentinel_session',id,life,this.secure);
      setCookie(res,'sentinel_form','',0,this.secure);
      return true;
    } finally { this.active--; }
  }
  signOut(res,session) {
    this.sessions.delete(session.key);
    setCookie(res,'sentinel_session','',0,this.secure);
  }
}
