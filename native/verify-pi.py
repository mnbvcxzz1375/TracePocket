# SPDX-License-Identifier: MIT
# Native Pi smoke test; adapted from the MIT preview fixture without changing the original.
import json, os, pathlib, re, secrets, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
root = pathlib.Path(sys.argv[1]).resolve()
pi = pathlib.Path(sys.argv[2]).resolve()
assert (root/'native/pi.ts').is_file()
daemon = pathlib.Path(sys.argv[3]).resolve()
assert os.access(daemon,os.X_OK)
with tempfile.TemporaryDirectory(prefix='azpi-e2e-') as t:
    t=pathlib.Path(t); w=t/'fixture'; w.mkdir(); a=t/'profile'; a.mkdir(); tmp=t/'temp'; tmp.mkdir()
    evidence={f"FIXTURE_RELEASE_{i:02d}":secrets.token_hex(10) for i in range(40)}
    entries={i*83+22:(k,v) for i,(k,v) in enumerate(evidence.items())}
    (w/'fixture.py').write_text("from pathlib import Path\nwith Path('executions').open('a') as f: f.write('once\\n')\nentries="+repr(entries)+"\nfor i in range(3400):\n print(' '.join(entries[i]) if i in entries else f'ci dry-run output normal noncritical line {i:04d}')\n")
    state={"turns":0,"id":None,"preview_contains_nonce":None,"quote":None,"chosen":None}
    class Server(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_POST(self):
            req=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert req.get('stream') is True
            assert {'bash','archive_query'} <= {x['function']['name'] for x in req['tools']}
            state['turns']+=1
            done=state['turns']; tool_msgs=[m for m in req['messages'] if m['role']=='tool']
            if done==1:
                name,args='bash',{'command':'python3 fixture.py','timeout':15}
            elif done==2:
                preview=tool_msgs[-1]['content']
                absent=[(k,v) for k,v in evidence.items() if v not in preview]
                assert absent, "no withheld evidence exists"
                state['chosen']=absent[len(absent)//2]
                state['preview_contains_nonce']=state['chosen'][1] in preview
                match=re.search(r'artifact_id=(\d+)',preview)
                assert match, "Bash preview has no real archive handle"
                state['id']=int(match[1])
                name,args='archive_query',{'mode':'literal','query':state['chosen'][0],'artifact_id':state['id'],'budget_bytes':1024}
            else:
                quote=tool_msgs[-1]['content']
                label,nonce=state['chosen']
                state['quote']=f'{label} {nonce}' in quote
                assert state['quote'], "exact originating line missing"
                name,args=None,None
            d={'role':'assistant'}
            if name: d['tool_calls']=[{'id':f'call_fixture_{done}','index':0,'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]
            else: d['content']='VERIFIED '+state['chosen'][1]
            base={'id':f'completion{done}','object':'chat.completion.chunk','created':0,'model':'agentzip-fixture'}
            chunks=[{**base,'choices':[{'index':0,'delta':d,'finish_reason':None}]},{**base,'choices':[{'index':0,'delta':{},'finish_reason':'tool_calls' if name else 'stop'}],'usage':{'prompt_tokens':400,'completion_tokens':31,'total_tokens':431}}]
            out=(''.join('data: '+json.dumps(c)+'\n\n' for c in chunks)+'data: [DONE]\n\n').encode()
            self.send_response(200); self.send_header('Content-Type','text/event-stream'); self.send_header('Content-Length',str(len(out))); self.end_headers(); self.wfile.write(out)
    server=ThreadingHTTPServer(('127.0.0.1',0),Server); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    (a/'models.json').write_text(json.dumps({'providers':{'fixture':{'baseUrl':f'http://127.0.0.1:{server.server_port}/v1','api':'openai-completions','apiKey':'local-fixture-not-a-secret','models':[{'id':'agentzip-fixture','name':'AgentZip fixture','contextWindow':32768,'maxTokens':512,'reasoning':False,'input':['text'],'cost':{'input':0,'output':0,'cacheRead':0,'cacheWrite':0}}]}}}))
    env={**os.environ,'PI_CODING_AGENT_DIR':str(a),'TRACEPOCKET_ENABLE':'1','AGENTZIP_DAEMON_BIN':str(daemon),'TMPDIR':str(tmp),'NO_PROXY':'localhost,127.0.0.1','no_proxy':'localhost,127.0.0.1'}
    def cmd(*args, **extras):
        return subprocess.run([str(pi),*args],cwd=w,env=env,capture_output=True,text=True,timeout=30,**extras)
    install=cmd('install',str(root)); assert install.returncode==0,install.stdout+install.stderr
    listed=cmd('list'); assert listed.returncode==0 and str(root) in listed.stdout,listed.stdout+listed.stderr
    run=subprocess.run([str(pi),'--no-session','--no-mcp','--provider','fixture','--model','agentzip-fixture','--mode','json','--thinking','off','--tools','bash,archive_query','--print','Run the bundled CI fixture and recover its original release proof without re-running.'],cwd=w,env=env,capture_output=True,text=True,timeout=48)
    server.shutdown()
    assert run.returncode==0,run.stdout[-2400:]+run.stderr[-2400:]
    assert state['turns']==3 and state['quote'] and not state['preview_contains_nonce'], state
    assert 'VERIFIED '+state['chosen'][1] in run.stdout,run.stdout[-2000:]
    assert (w/'executions').read_text()=='once\n'
    assert not list(tmp.glob('azpi-*')),list(tmp.glob('azpi-*'))
    assert not list(a.rglob('*.jsonl')),list(a.rglob('*.jsonl'))
    remove=cmd('remove',str(root)); assert remove.returncode==0,remove.stdout+remove.stderr
    listed=cmd('list'); assert listed.returncode==0 and str(root) not in listed.stdout,listed.stdout+listed.stderr
    print(json.dumps({'install':True,'uninstall':True,'actual_pi_tool_rounds':state['turns'],
                      'archived_bash_executions':1,'exact_archive_line':state['quote'],
                      'nonce_in_initial_preview':state['preview_contains_nonce'],'session_file_written':False,
                      'temporary_archive_from_fixture_left_over':False,'installed_entrypoint':'native package','model':'local scripted provider'},ensure_ascii=False))
