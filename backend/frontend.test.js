import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

test('all inline JavaScript in the existing dialer HTML parses',async()=>{
 const here=path.dirname(fileURLToPath(import.meta.url));
 const html=await readFile(path.join(here,'..','index.html'),'utf8');
 const scripts=[...html.matchAll(/<script(?:\\s[^>]*)?>([\\s\\S]*?)<\\/script>/gi)];
 assert.ok(scripts.length>0,'expected at least one inline script');
 scripts.forEach((match,index)=>{
  assert.doesNotThrow(()=>new vm.Script(match[1],{filename:`index-inline-${index+1}.js`}));
 });
});
