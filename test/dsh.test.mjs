import test from 'node:test'
import assert from 'node:assert/strict'
import { Context } from '@deepseek-ai/cordis'
import Tools, {defineTool} from '@deepseek-ai/dsh-tools'
import {apply as native} from '@deepseek-ai/dsh-tool-registry-native'
import {apply} from '../dsh/index.mjs'

test('real DSH registry projects long text and isolates readback', async ()=>{
 const ctx=new Context()
 ctx.provide('systemPrompt')
 ctx.set('systemPrompt',{tools(){},section(){}})
 new Tools(ctx)
 native(ctx,{})
 const agent={},other={}
 let n=0
 const invoke=async(name,args={},who=agent)=>(await ctx.tools.execute({calls:[{type:'tool_call',id:'case'+ ++n,name,arguments:args}],agent:who,signal:new AbortController().signal})).results[0].result
 const log='ordinary output 1234567890\n'.repeat(400)+'evidence-76543\n'+'end of task\n'.repeat(600)
 let raw='short'
 ctx.tools.register(defineTool({name:'bash',host:'independent',description:'fixture',parameters:{},
  output:{schema:{type:'string'},render:(_,text)=>[{type:'text',text}]},async execute(){return raw}}))
 const fiber=ctx.plugin({name:'tracepocket',apply})
 try {
   assert.equal((await invoke('bash')).content[0].text,raw)
   raw=log
   const got=await invoke('bash')
   assert.equal(got.isError,false)
   assert.equal(got.value,raw)
   const body=got.content[0].text
   assert.ok(Buffer.byteLength(body)<=4096)
   assert.doesNotMatch(body,/archive_query/)
   const id=Number(body.match(/TracePocket artifact_id=(\d+)/)?.[1])
   assert.ok(id)
   const query={artifact_id:id,query:'evidence-76543'}
   assert.match((await invoke('tracepocket_read',query)).content[0].text,/evidence-76543/)
   assert.match((await invoke('tracepocket_read',query,other)).content[0].text,/No matching/)
   raw='other content\n'.repeat(1200)
   await invoke('bash',{},other)
   assert.match((await invoke('tracepocket_read',query,other)).content[0].text,/No matching/)
   assert.match((await invoke('tracepocket_read',query)).content[0].text,/evidence-76543/)
 } finally {await fiber.dispose()}
})
