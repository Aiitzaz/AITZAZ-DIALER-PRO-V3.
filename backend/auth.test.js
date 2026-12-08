import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import Database from 'better-sqlite3';

const port=32000+Math.floor(Math.random()*20000);
const base=`http://127.0.0.1:${port}`;
const origin='http://localhost:5173';
const adminPassword='TestAdminPassword-123!';
let directory;
let child;

async function request(route,{method='GET',body,cookie,csrf}={}){
 const headers={Origin:origin};
 if(body!==undefined) headers['Content-Type']='application/json';
 if(cookie) headers.Cookie=cookie;
 if(csrf) headers['X-CSRF-Token']=csrf;
 const response=await fetch(base+route,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
 const data=await response.json().catch(()=>({}));
 return {response,data};
}
async function waitUntilReady(){
 for(let i=0;i<60;i++){
  try{const r=await fetch(base+'/health');if(r.ok)return;}catch{}
  await new Promise(resolve=>setTimeout(resolve,150));
 }
 throw new Error('Backend did not become ready');
}

test('server authentication: bootstrap, login, CSRF, roles, logout and password hashing',async()=>{
 directory=await mkdtemp(path.join(tmpdir(),'aitzaz-auth-test-'));
 const dbFile=path.join(directory,'test.sqlite');
 child=spawn(process.execPath,['server.js'],{
  cwd:path.dirname(new URL(import.meta.url).pathname),
  env:{
   ...process.env,
   NODE_ENV:'test',
   PORT:String(port),
   DATABASE_FILE:dbFile,
   ADMIN_USERNAME:'admin',
   ADMIN_PASSWORD:adminPassword,
   APP_API_KEY:'test-service-api-key',
   ALLOWED_ORIGINS:origin,
   COOKIE_SAME_SITE:'Lax',
   COOKIE_SECURE:'false',
   TELNYX_API_KEY:'test-telnyx-key',
   TELNYX_CONNECTION_ID:'test-connection',
   TELNYX_FROM_NUMBER:'+12025550123',
   PUBLIC_BASE_URL:'https://example.test',
   TELNYX_PUBLIC_KEY:'dGVzdA=='
  },
  stdio:'ignore'
 });
 try{
  await waitUntilReady();
  const db=new Database(dbFile);
  const stored=db.prepare('SELECT password_hash FROM users WHERE username=?').get('admin');
  assert.ok(stored.password_hash.startsWith('$2'));
  assert.notEqual(stored.password_hash,adminPassword);
  db.close();

  const login=await request('/api/v1/auth/login',{method:'POST',body:{username:'admin',password:adminPassword}});
  assert.equal(login.response.status,200);
  assert.equal(login.data.user.role,'Admin');
  assert.ok(login.data.csrf_token);
  const setCookies=login.response.headers.getSetCookie?.()||[login.response.headers.get('set-cookie')||''];
  const cookie=setCookies.map(x=>x.trim()).find(x=>x.startsWith('aitzaz_session='));
  assert.ok(cookie,'HttpOnly session cookie should be set');
  const csrfCookie=(setCookies.map(x=>x.trim()).find(x=>x.startsWith('aitzaz_csrf='))||'').split(';')[0];
  const sessionCookie=[cookie.split(';')[0],csrfCookie].filter(Boolean).join('; ');
  const csrf=login.data.csrf_token;

  const me=await request('/api/v1/auth/me',{cookie:sessionCookie});
  assert.equal(me.response.status,200);
  assert.equal(me.data.user.username,'admin');
  assert.equal(me.data.csrf_token,csrf);

  const rejected=await request('/api/v1/auth/users',{method:'POST',cookie:sessionCookie,body:{username:'agent01',display_name:'Agent One',password:'AgentPassword-123!',role:'Agent'}});
  assert.equal(rejected.response.status,403,'mutating session requests require CSRF');

  const created=await request('/api/v1/auth/users',{method:'POST',cookie:sessionCookie,csrf,body:{username:'agent01',display_name:'Agent One',password:'AgentPassword-123!',role:'Agent'}});
  assert.equal(created.response.status,201);

  const agentLogin=await request('/api/v1/auth/login',{method:'POST',body:{username:'agent01',password:'AgentPassword-123!'}});
  assert.equal(agentLogin.response.status,200);
  const agentCookies=agentLogin.response.headers.getSetCookie?.()||[agentLogin.response.headers.get('set-cookie')||''];
  const agentSession=(agentCookies.map(x=>x.trim()).find(x=>x.startsWith('aitzaz_session='))||'').split(';')[0];
  const agentCsrf=(agentCookies.map(x=>x.trim()).find(x=>x.startsWith('aitzaz_csrf='))||'').split(';')[0];
  const agentCookie=[agentSession,agentCsrf].filter(Boolean).join('; ');
  const forbidden=await request('/api/v1/auth/users',{cookie:agentCookie});
  assert.equal(forbidden.response.status,403,'Agent cannot list user accounts');

  const logout=await request('/api/v1/auth/logout',{method:'POST',cookie:sessionCookie,csrf});
  assert.equal(logout.response.status,200);
  const afterLogout=await request('/api/v1/auth/me',{cookie:sessionCookie});
  assert.equal(afterLogout.response.status,401);
 }finally{
  if(child){child.kill('SIGTERM');}
  if(directory) await rm(directory,{recursive:true,force:true});
 }
});
