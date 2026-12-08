import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const required = ['TELNYX_API_KEY','TELNYX_CONNECTION_ID','TELNYX_FROM_NUMBER','PUBLIC_BASE_URL','TELNYX_PUBLIC_KEY'];
const missing = required.filter(k => !process.env[k] || process.env[k].includes('REPLACE') || process.env[k].includes('YOUR-'));
const app = express();
app.disable('x-powered-by');
app.use(helmet());

const origins = (process.env.ALLOWED_ORIGINS || '').split(',').map(x=>x.trim()).filter(Boolean);
app.use(cors({
 origin(origin, cb) {
  if (!origin) return cb(null, true);
  if (origins.includes(origin)) return cb(null, true);
  return cb(null, false);
 },
 credentials: true
}));
app.use((req,res,next)=>{
 const origin=req.get('origin');
 if(origin && !origins.includes(origin)) return res.status(403).json({error:'Origin is not allowed. Configure ALLOWED_ORIGINS.'});
 next();
});
app.use(express.json({limit:'256kb', verify:(req,res,buf)=>{req.rawBody=Buffer.from(buf)}}));
app.use(rateLimit({windowMs:60_000,limit:90,standardHeaders:true,legacyHeaders:false}));
const authLimiter=rateLimit({windowMs:15*60_000,limit:10,standardHeaders:true,legacyHeaders:false,message:{error:'Too many authentication attempts. Try again later.'}});

const dbFile = process.env.DATABASE_FILE || './data/dialer.sqlite';
fs.mkdirSync(path.dirname(path.resolve(dbFile)), {recursive:true});
const db = new Database(dbFile);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS leads (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, phone TEXT NOT NULL,
 consent_status TEXT NOT NULL DEFAULT 'unknown', consent_source TEXT, consent_at TEXT,
 dnc INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS calls (
 id INTEGER PRIMARY KEY AUTOINCREMENT, lead_id INTEGER, call_control_id TEXT UNIQUE,
 direction TEXT NOT NULL, to_number TEXT, from_number TEXT, state TEXT,
 outcome TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT,
 FOREIGN KEY(lead_id) REFERENCES leads(id)
);
CREATE TABLE IF NOT EXISTS webhook_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE, event_type TEXT,
 call_control_id TEXT, payload TEXT, received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS inbound_calls (
 id INTEGER PRIMARY KEY AUTOINCREMENT, call_control_id TEXT UNIQUE NOT NULL,
 from_number TEXT, to_number TEXT, state TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL COLLATE NOCASE UNIQUE,
 display_name TEXT NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('Admin','Supervisor','Agent')),
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 last_login_at TEXT
);
CREATE TABLE IF NOT EXISTS auth_sessions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE,
 csrf_hash TEXT NOT NULL,
 expires_at INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 last_seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);
`);

const SESSION_COOKIE='aitzaz_session';
const SESSION_TTL_SECONDS=12*60*60;
const COOKIE_SAME_SITE=(process.env.COOKIE_SAME_SITE || 'Lax').toLowerCase();
const COOKIE_SECURE=process.env.NODE_ENV==='production' || process.env.COOKIE_SECURE==='true';
const apiKey=process.env.APP_API_KEY || '';
const sha256=value=>crypto.createHash('sha256').update(value).digest('hex');
const safeEqual=(left,right)=>{
 const a=Buffer.from(String(left||'')), b=Buffer.from(String(right||''));
 return a.length===b.length && a.length>0 && crypto.timingSafeEqual(a,b);
};
function readCookie(req,name){
 const header=req.headers.cookie||'';
 for(const part of header.split(';')){
  const i=part.indexOf('=');
  if(i<0) continue;
  if(part.slice(0,i).trim()===name) return decodeURIComponent(part.slice(i+1).trim());
 }
 return '';
}
function setSessionCookies(res,token,csrf){
 const sameSite=COOKIE_SAME_SITE==='none'?'None':COOKIE_SAME_SITE==='strict'?'Strict':'Lax';
 const secure=COOKIE_SECURE?' Secure':'';
 res.setHeader('Set-Cookie',[
  `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=${SESSION_TTL_SECONDS}${secure}`,
  `aitzaz_csrf=${encodeURIComponent(csrf)}; Path=/; SameSite=${sameSite}; Max-Age=${SESSION_TTL_SECONDS}${secure}`
 ]);
}
function setCsrfCookie(res,csrf){
 const sameSite=COOKIE_SAME_SITE==='none'?'None':COOKIE_SAME_SITE==='strict'?'Strict':'Lax';
 const secure=COOKIE_SECURE?' Secure':'';
 res.append('Set-Cookie',`aitzaz_csrf=${encodeURIComponent(csrf)}; Path=/; SameSite=${sameSite}; Max-Age=${SESSION_TTL_SECONDS}${secure}`);
}
function clearSessionCookies(res){
 const secure=COOKIE_SECURE?' Secure':'';
 res.setHeader('Set-Cookie',[
  `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`,
  `aitzaz_csrf=; Path=/; SameSite=Lax; Max-Age=0${secure}`
 ]);
}
function issueSession(user,res){
 const token=crypto.randomBytes(32).toString('base64url');
 const csrf=crypto.randomBytes(32).toString('base64url');
 const now=Math.floor(Date.now()/1000);
 db.prepare('INSERT INTO auth_sessions(user_id,token_hash,csrf_hash,expires_at,last_seen_at) VALUES(?,?,?,?,?)')
  .run(user.id,sha256(token),sha256(csrf),now+SESSION_TTL_SECONDS,now);
 setSessionCookies(res,token,csrf);
 return csrf;
}

// One-time administrator provisioning: set ADMIN_USERNAME and ADMIN_PASSWORD in the
// hosting environment before the first start. The password is hashed immediately;
// it is never stored in plaintext in SQLite.
const adminUsername=(process.env.ADMIN_USERNAME||'').trim();
const adminPassword=process.env.ADMIN_PASSWORD||'';
if(db.prepare('SELECT COUNT(*) AS count FROM users').get().count===0 && adminUsername && adminPassword){
 if(adminPassword.length<12) throw new Error('ADMIN_PASSWORD must be at least 12 characters for initial provisioning.');
 db.prepare('INSERT INTO users(username,display_name,password_hash,role) VALUES(?,?,?,?)')
  .run(adminUsername,adminUsername,bcrypt.hashSync(adminPassword,12),'Admin');
 console.log('Initial administrator account provisioned from environment.');
}

function auth(req,res,next){
 const bearer=req.get('authorization')?.replace(/^Bearer\s+/i,'')||'';
 if(apiKey && safeEqual(bearer,apiKey)){
  req.authUser={id:null,username:'service-account',display_name:'Service account',role:'Service'};
  req.authMethod='api-key';
  return next();
 }
 const token=readCookie(req,SESSION_COOKIE);
 if(!token) return res.status(401).json({error:'Authentication required'});
 const now=Math.floor(Date.now()/1000);
 db.prepare('DELETE FROM auth_sessions WHERE expires_at<=?').run(now);
 const row=db.prepare(`SELECT s.id AS session_id,s.csrf_hash,s.expires_at,u.id,u.username,u.display_name,u.role,u.active
  FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`).get(sha256(token));
 if(!row || !row.active || row.expires_at<=now) return res.status(401).json({error:'Session expired or invalid'});
 req.authSession=row;
 req.authUser={id:row.id,username:row.username,display_name:row.display_name,role:row.role};
 req.authMethod='session';
 if(!['GET','HEAD','OPTIONS'].includes(req.method)){
  const supplied=req.get('x-csrf-token')||'';
  const csrfCookie=readCookie(req,'aitzaz_csrf');
  if(!safeEqual(supplied,csrfCookie) || !safeEqual(sha256(supplied),row.csrf_hash)) return res.status(403).json({error:'Invalid CSRF token'});
 }
 db.prepare('UPDATE auth_sessions SET last_seen_at=? WHERE id=?').run(now,row.session_id);
 next();
}
function requireRole(...roles){
 return (req,res,next)=>{
  if(req.authMethod==='api-key' && roles.includes('Service')) return next();
  if(!req.authUser || !roles.includes(req.authUser.role)) return res.status(403).json({error:'Insufficient permissions'});
  next();
 };
}
function telnyxReady(){return missing.length===0;}
async function telnyx(pathname, body){
 const r=await fetch(`https://api.telnyx.com/v2${pathname}`,{method:'POST',headers:{Authorization:`Bearer ${process.env.TELNYX_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify(body)});
 const data=await r.json().catch(()=>({}));
 if(!r.ok) throw Object.assign(new Error(data?.errors?.[0]?.detail || `Telnyx API returned ${r.status}`),{status:r.status,details:data});
 return data.data || data;
}
function verifyTelnyx(req){
 const signature=req.get('telnyx-signature-ed25519');
 const timestamp=req.get('telnyx-timestamp');
 const publicKey=process.env.TELNYX_PUBLIC_KEY;
 if(!signature || !timestamp || !publicKey || !req.rawBody) return false;
 try{
  const raw=Buffer.from(publicKey,'base64');
  const der=Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]);
  const key=crypto.createPublicKey({key:der,format:'der',type:'spki'});
  const ts=Number(timestamp);
  if(!Number.isFinite(ts) || Math.abs(Date.now()/1000-ts)>300) return false;
  const signed=Buffer.concat([Buffer.from(`${timestamp}|`),req.rawBody]);
  return crypto.verify(null,signed,key,Buffer.from(signature,'base64'));
 }catch{return false;}
}

const loginSchema=z.object({username:z.string().trim().min(1).max(80),password:z.string().min(1).max(200)});
const createUserSchema=z.object({
 username:z.string().trim().min(3).max(40).regex(/^[a-zA-Z0-9._-]+$/),
 display_name:z.string().trim().min(1).max(100),
 password:z.string().min(12).max(200),
 role:z.enum(['Supervisor','Agent'])
});

app.get('/health',(req,res)=>res.json({ok:true,service:'AITZAZ DIALER PRO',telnyx_configured:telnyxReady(),missing_configuration:missing,connection_id:process.env.TELNYX_CONNECTION_ID||null}));
app.post('/api/v1/auth/login',authLimiter,(req,res)=>{
 const parsed=loginSchema.safeParse(req.body);
 if(!parsed.success) return res.status(400).json({error:'Username and password are required'});
 const user=db.prepare('SELECT id,username,display_name,password_hash,role,active FROM users WHERE username=? COLLATE NOCASE').get(parsed.data.username);
 if(!user || !user.active || !bcrypt.compareSync(parsed.data.password,user.password_hash)) return res.status(401).json({error:'Invalid username or password'});
 const csrfToken=issueSession(user,res);
 db.prepare('UPDATE users SET last_login_at=CURRENT_TIMESTAMP WHERE id=?').run(user.id);
 res.json({ok:true,csrf_token:csrfToken,user:{id:user.id,username:user.username,display_name:user.display_name,role:user.role}});
});
app.get('/api/v1/auth/me',auth,(req,res)=>{
 if(req.authMethod!=='session') return res.status(400).json({error:'Use a user session for this endpoint'});
 const csrf=crypto.randomBytes(32).toString('base64url');
 db.prepare('UPDATE auth_sessions SET csrf_hash=? WHERE id=?').run(sha256(csrf),req.authSession.session_id);
 setCsrfCookie(res,csrf);
 res.json({user:req.authUser,csrf_token:csrf});
});
app.post('/api/v1/auth/logout',auth,(req,res)=>{
 if(req.authMethod==='session') db.prepare('DELETE FROM auth_sessions WHERE id=?').run(req.authSession.session_id);
 clearSessionCookies(res);
 res.json({ok:true});
});
app.get('/api/v1/auth/users',auth,requireRole('Admin'),(req,res)=>{
 const users=db.prepare('SELECT id,username,display_name,role,active,created_at,last_login_at FROM users ORDER BY id').all();
 res.json({users});
});
app.post('/api/v1/auth/users',auth,requireRole('Admin'),(req,res)=>{
 const parsed=createUserSchema.safeParse(req.body);
 if(!parsed.success) return res.status(400).json({error:'Invalid user details',issues:parsed.error.issues});
 const x=parsed.data;
 try{
  const result=db.prepare('INSERT INTO users(username,display_name,password_hash,role) VALUES(?,?,?,?)')
   .run(x.username,x.display_name,bcrypt.hashSync(x.password,12),x.role);
  res.status(201).json({user:{id:Number(result.lastInsertRowid),username:x.username,display_name:x.display_name,role:x.role,active:true}});
 }catch(e){
  if(String(e.code||'').includes('SQLITE_CONSTRAINT')) return res.status(409).json({error:'Username already exists'});
  throw e;
 }
});
app.post('/api/v1/auth/users/:id/disable',auth,requireRole('Admin'),(req,res)=>{
 const id=Number(req.params.id);
 if(!Number.isSafeInteger(id)||id<=0) return res.status(400).json({error:'Invalid user ID'});
 if(id===req.authUser.id) return res.status(400).json({error:'You cannot disable your own account'});
 const result=db.prepare('UPDATE users SET active=0 WHERE id=?').run(id);
 if(!result.changes) return res.status(404).json({error:'User not found'});
 db.prepare('DELETE FROM auth_sessions WHERE user_id=?').run(id);
 res.json({ok:true,disabled:true});
});
app.post('/api/v1/auth/users/:id/enable',auth,requireRole('Admin'),(req,res)=>{
 const id=Number(req.params.id);
 if(!Number.isSafeInteger(id)||id<=0) return res.status(400).json({error:'Invalid user ID'});
 const result=db.prepare('UPDATE users SET active=1 WHERE id=?').run(id);
 if(!result.changes) return res.status(404).json({error:'User not found'});
 res.json({ok:true,enabled:true});
});

app.get('/api/v1/status',auth,requireRole('Admin','Supervisor','Service'),(req,res)=>res.json({ok:true,telnyx_configured:telnyxReady(),connection_id:process.env.TELNYX_CONNECTION_ID,from_number:process.env.TELNYX_FROM_NUMBER,transfer_number_configured:Boolean(process.env.AGENT_TRANSFER_NUMBER)}));

const leadSchema=z.object({name:z.string().min(1).max(120),phone:z.string().regex(/^\+[1-9]\d{7,14}$/),consent_status:z.enum(['yes','no','unknown']),consent_source:z.string().max(300).optional()});
app.post('/api/v1/leads',auth,requireRole('Admin','Supervisor','Agent','Service'),(req,res)=>{
 const parsed=leadSchema.safeParse(req.body); if(!parsed.success)return res.status(400).json({error:'Invalid lead',issues:parsed.error.issues});
 const x=parsed.data; const result=db.prepare('INSERT INTO leads(name,phone,consent_status,consent_source,consent_at,dnc) VALUES(?,?,?,?,?,0)').run(x.name,x.phone,x.consent_status,x.consent_source||null,x.consent_status==='yes'?new Date().toISOString():null);
 res.status(201).json({id:Number(result.lastInsertRowid)});
});
app.post('/api/v1/leads/:id/dnc',auth,requireRole('Admin','Supervisor','Agent','Service'),(req,res)=>{const r=db.prepare("UPDATE leads SET dnc=1,consent_status='no' WHERE id=?").run(Number(req.params.id));if(!r.changes)return res.status(404).json({error:'Lead not found'});res.json({ok:true,dnc:true});});

const outboundSchema=z.object({lead_id:z.number().int().positive()});
app.post('/api/v1/calls/outbound',auth,requireRole('Admin','Supervisor','Agent','Service'),async(req,res)=>{
 if(!telnyxReady())return res.status(503).json({error:'Telnyx is not fully configured',missing_configuration:missing});
 const parsed=outboundSchema.safeParse(req.body);if(!parsed.success)return res.status(400).json({error:'lead_id is required'});
 const lead=db.prepare('SELECT * FROM leads WHERE id=?').get(parsed.data.lead_id);
 if(!lead)return res.status(404).json({error:'Lead not found'});
 if(lead.dnc || lead.consent_status!=='yes')return res.status(403).json({error:'Call blocked: lead must have documented consent and must not be on DNC'});
 try{
  const call=await telnyx('/calls',{connection_id:process.env.TELNYX_CONNECTION_ID,to:lead.phone,from:process.env.TELNYX_FROM_NUMBER,webhook_url:`${process.env.PUBLIC_BASE_URL.replace(/\/$/,'')}/webhooks/telnyx`,webhook_url_method:'POST'});
  db.prepare('INSERT INTO calls(lead_id,call_control_id,direction,to_number,from_number,state) VALUES(?,?,?,?,?,?)').run(lead.id,call.call_control_id,'outbound',lead.phone,process.env.TELNYX_FROM_NUMBER,call.call_leg_id?'initiated':'created');
  res.status(202).json({ok:true,call_control_id:call.call_control_id,call_leg_id:call.call_leg_id,call_session_id:call.call_session_id});
 }catch(e){res.status(e.status||502).json({error:'Telnyx call request failed',detail:e.message});}
});

const transferSchema=z.object({call_control_id:z.string().min(5),to:z.string().regex(/^\+[1-9]\d{7,14}$/).optional()});
app.post('/api/v1/calls/transfer',auth,requireRole('Admin','Supervisor','Agent','Service'),async(req,res)=>{
 const p=transferSchema.safeParse(req.body);if(!p.success)return res.status(400).json({error:'Valid call_control_id required'});
 const target=p.data.to||process.env.AGENT_TRANSFER_NUMBER;if(!target)return res.status(400).json({error:'Set AGENT_TRANSFER_NUMBER or provide transfer destination'});
 try{const result=await telnyx(`/calls/${encodeURIComponent(p.data.call_control_id)}/actions/transfer`,{to:target});res.json({ok:true,result});}
 catch(e){res.status(e.status||502).json({error:'Transfer request failed',detail:e.message});}
});

app.post('/webhooks/telnyx',async(req,res)=>{
 if(!verifyTelnyx(req))return res.status(401).json({error:'Invalid or expired Telnyx webhook signature'});
 const event=req.body?.data;const payload=event?.payload||{};const eventId=event?.id||null;const type=event?.event_type||'unknown';const callId=payload?.call_control_id||null;
 try{
  const saved=db.prepare('INSERT OR IGNORE INTO webhook_events(event_id,event_type,call_control_id,payload) VALUES(?,?,?,?)').run(eventId,type,callId,JSON.stringify(req.body));
  if(!saved.changes)return res.status(200).json({received:true,duplicate:true});
  if(callId){
   const state=payload?.state||type;
   db.prepare('UPDATE calls SET state=?,updated_at=CURRENT_TIMESTAMP WHERE call_control_id=?').run(state,callId);
   if(type==='call.initiated' && payload?.direction==='incoming'){
    db.prepare('INSERT OR IGNORE INTO inbound_calls(call_control_id,from_number,to_number,state) VALUES(?,?,?,?)').run(callId,payload.from||null,payload.to||null,'ringing');
    if(process.env.INBOUND_MODE==='ring_agent' && process.env.AGENT_TRANSFER_NUMBER){
     try{
      await telnyx(`/calls/${encodeURIComponent(callId)}/actions/answer`,{});
      await telnyx(`/calls/${encodeURIComponent(callId)}/actions/transfer`,{to:process.env.AGENT_TRANSFER_NUMBER});
      db.prepare("UPDATE inbound_calls SET state='transferred_to_agent' WHERE call_control_id=?").run(callId);
     }catch(routeError){
      console.error('Inbound routing failed:',routeError.message);
      db.prepare("UPDATE inbound_calls SET state='routing_failed' WHERE call_control_id=?").run(callId);
     }
    }
   }
  }
 }catch(e){return res.status(500).json({error:'Could not persist webhook event'});}
 res.status(200).json({received:true});
});
app.get('/api/v1/inbound-calls',auth,requireRole('Admin','Supervisor','Agent','Service'),(req,res)=>{
 const rows=db.prepare('SELECT * FROM inbound_calls ORDER BY id DESC LIMIT 200').all();
 res.json({calls:rows});
});
app.get('/api/v1/calls',auth,requireRole('Admin','Supervisor','Agent','Service'),(req,res)=>{const rows=db.prepare('SELECT * FROM calls ORDER BY id DESC LIMIT 200').all();res.json({calls:rows});});

app.use((err,req,res,next)=>{console.error(err.message);res.status(500).json({error:'Internal server error'});});
const port=Number(process.env.PORT||3000);
app.listen(port,()=>{console.log(`AITZAZ DIALER PRO backend listening on ${port}`);if(missing.length)console.warn('Telnyx configuration still missing:',missing.join(', '));});
