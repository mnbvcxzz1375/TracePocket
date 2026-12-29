import assert from 'node:assert/strict'
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import register from 'tracepocket-pi/runtime/core/index.mjs'
const tools=new Map(), commands=new Map(), hooks=[]
register({on:(key,f)=>{if(key==='session_shutdown')hooks.push(f)},registerTool:t=>tools.set(t.name,t),registerCommand:(name,c)=>commands.set(name,c)})
const cwd=mkdtempSync(join(tmpdir(),'tp-proof-'))
const branch=[]
const ctx={cwd,sessionManager:{getSessionId:()=> 'test',getBranch:()=>branch,getSessionFile:()=>undefined}}
try {
 for(const cmd of ['az-check','az-compare','az-unittest','az-failures']) assert.ok(commands.has(cmd))
 writeFileSync(join(cwd,'sample.log'),'building test 1234567890\n'.repeat(1700)+'needle_4056\n'+'another line of output\n'.repeat(1700))
 const output=await tools.get('bash').execute('test',{command:'cat sample.log'},undefined,undefined,ctx)
 const id=output.details.agentzip.artifact_id
 assert.ok(id)
 assert.ok(Buffer.byteLength(output.content[0].text)<=4096)
 const found=await tools.get('archive_query').execute('lookup',{artifact_id:id,mode:'literal',query:'needle_4056'},undefined,undefined,ctx)
 assert.match(found.content[0].text,/needle_4056/)
 console.log('Pi package PASS',id,Buffer.byteLength(output.content[0].text),[...commands.keys()])
} finally {
 for(const f of hooks) await f({},ctx)
 rmSync(cwd,{recursive:true,force:true})
}
