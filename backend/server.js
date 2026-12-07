import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import Database from 'better-sqlite3';
import { z } from 'zod';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const required = ['APP_API_KEY','TELNYX_API_KEY','TELNYX_CONNECTION_ID','TELNYX_FROM_NUMBER','PUBLIC_BASE_URL','TELNYX_PUBLIC_KEY'];
const missing = required.filter(k => !process.env[k] || process.env[k].includes('REPLACE') || process.env[k].includes('YOUR-'));
const app = express();
app.disable('x-powered-by');
app.use(helmet());
const origins = (process.env.ALLOWED_ORIGINS || '').split(',').map(x=>x.trim()).filter(Boolean);
app.use(cors({origin(origin, cb){ if(!origin || origins.length===0 || origins.includes(origin)) return cb(null,true); cb(new Error('Origin not allowed')); }}));
app.use(express.json({limit:'256kb', verify:(req,res,buf)=>{req.rawBody=Buffer.from(buf)}}));
app.use(rateLimit({windowMs:60_000,limit:90,standardHeaders:true,legacyHeaders:false}));

const dbFile = process.env.DATABASE_FILE || './data/dialer.sqlite';
fs.mkdirSync(path.dirname(path.resolve(dbFile)), {recursive:true});
const db = new Database(dbFile);
db.pragma('journal_mode = WAL');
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
);`);

const apiKey = process.env.APP_API_KEY || '';
function auth(req,res,next){
 const got = req.get('authorization')?.replace(/^Bearer\s+/i,'') || '';
 const a=Buffer.from(got), b=Buffer.from(apiKey);
 if(!apiKey || a.length!==b.length || !crypto.timingSafeEqual(a,b)) return res.status(401).json({error:'Unauthorized'});
 next();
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
   // Telnyx supplies a raw Ed25519 public key encoded as base64.
   const der=Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]);
   const key=crypto.createPublicKey({key:der,format:'der',type:'spki'});
   const ts=Number(timestamp);
   if(!Number.isFinite(ts) || Math.abs(Date.now()/1000-ts)>300) return false;
   const signed=Buffer.concat([Buffer.from(`${timestamp}|`),req.rawBody]);
   return crypto.verify(null,signed,key,Buffer.from(signature,'base64'));
 }catch{return false;}
}

app.get('/health',(req,res)=>res.json({ok:true,service:'AITZAZ DIALER PRO',telnyx_configured:telnyxReady(),missing_configuration:missing,connection_id:process.env.TELNYX_CONNECTION_ID||null}));
app.get('/api/v1/status',auth,(req,res)=>res.json({ok:true,telnyx_configured:telnyxReady(),connection_id:process.env.TELNYX_CONNECTION_ID,from_number:process.env.TELNYX_FROM_NUMBER,transfer_number_configured:Boolean(process.env.AGENT_TRANSFER_NUMBER)}));

const leadSchema=z.object({name:z.string().min(1).max(120),phone:z.string().regex(/^\+[1-9]\d{7,14}$/),consent_status:z.enum(['yes','no','unknown']),consent_source:z.string().max(300).optional()});
app.post('/api/v1/leads',auth,(req,res)=>{
 const parsed=leadSchema.safeParse(req.body); if(!parsed.success)return res.status(400).json({error:'Invalid lead',issues:parsed.error.issues});
 const x=parsed.data; const result=db.prepare('INSERT INTO leads(name,phone,consent_status,consent_source,consent_at,dnc) VALUES(?,?,?,?,?,0)').run(x.name,x.phone,x.consent_status,x.consent_source||null,x.consent_status==='yes'?new Date().toISOString():null);
 res.status(201).json({id:Number(result.lastInsertRowid)});
});
app.post('/api/v1/leads/:id/dnc',auth,(req,res)=>{const r=db.prepare("UPDATE leads SET dnc=1,consent_status='no' WHERE id=?").run(Number(req.params.id));if(!r.changes)return res.status(404).json({error:'Lead not found'});res.json({ok:true,dnc:true});});

const outboundSchema=z.object({lead_id:z.number().int().positive()});
app.post('/api/v1/calls/outbound',auth,async(req,res)=>{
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
app.post('/api/v1/calls/transfer',auth,async(req,res)=>{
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
  // Telnyx retries are acknowledged but never trigger a second transfer.
  if(!saved.changes)return res.status(200).json({received:true,duplicate:true});
  if(callId){
   const state=payload?.state||type;
   db.prepare('UPDATE calls SET state=?,updated_at=CURRENT_TIMESTAMP WHERE call_control_id=?').run(state,callId);
   if(type==='call.initiated' && payload?.direction==='incoming'){
    db.prepare('INSERT OR IGNORE INTO inbound_calls(call_control_id,from_number,to_number,state) VALUES(?,?,?,?)').run(callId,payload.from||null,payload.to||null,'ringing');
    // Inbound auto-routing is opt-in. Without explicit configuration, log the call only.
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
app.get('/api/v1/inbound-calls',auth,(req,res)=>{
 const rows=db.prepare('SELECT * FROM inbound_calls ORDER BY id DESC LIMIT 200').all();
 res.json({calls:rows});
});

app.get('/api/v1/calls',auth,(req,res)=>{const rows=db.prepare('SELECT * FROM calls ORDER BY id DESC LIMIT 200').all();res.json({calls:rows});});
app.use((err,req,res,next)=>{console.error(err.message);res.status(500).json({error:'Internal server error'});});
const port=Number(process.env.PORT||3000);
app.listen(port,()=>{console.log(`AITZAZ DIALER PRO backend listening on ${port}`);if(missing.length)console.warn('Configuration still missing:',missing.join(', '));});
