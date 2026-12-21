# SPDX-License-Identifier: MIT
# Native DSH smoke test; adapted from the MIT preview fixture without changing the original.
import json, os, pathlib, re, secrets, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
root = pathlib.Path(sys.argv[1]).resolve()
dsh = pathlib.Path(sys.argv[2]).resolve()
assert (root/'dsh/index.mjs').is_file()
daemon = pathlib.Path(sys.argv[3]).resolve()
assert os.access(daemon,os.X_OK)
with tempfile.TemporaryDirectory(prefix='tp-dsh-e2e-') as t:
    t=pathlib.Path(t); w=t/'fixture'; w.mkdir(); a=t/'profile'; a.mkdir(); tmp=t/'temp'; tmp.mkdir()
    evidence={f"FIXTURE_RELEASE_{i:02d}":secrets.token_hex(10) for i in range(40)}
    entries={i*14+22:(k,v) for i,(k,v) in enumerate(evidence.items())}
    (w/'fixture.py').write_text("from pathlib import Path\nwith Path('executions').open('a') as f: f.write('once\\n')\nentries="+repr(entries)+"\nfor i in range(680):\n print(' '.join(entries[i]) if i in entries else f'ci dry-run output normal noncritical line {i:04d}')\n")
    state={"turns":0,"id":None,"preview_contains_nonce":None,"quote":None,"chosen":None}
    class Server(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_POST(self):
            req=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert req.get('stream') is True
            assert {'bash','tracepocket_archive_query'} <= {x['function']['name'] for x in req.get('tools',[])}
            state['turns']+=1
            done=state['turns']; tool_msgs=[m for m in req['messages'] if m['role']=='tool']
            if done==1:
                name,args='bash',{'command':'python3 fixture.py','description':'Run a local synthetic CI fixture'}
            elif done==2:
                preview=json.dumps(tool_msgs[-1]['content'])
                absent=[(k,v) for k,v in evidence.items() if v not in preview]
                assert absent, "no withheld evidence exists"
                state['chosen']=absent[len(absent)//2]
                state['preview_contains_nonce']=state['chosen'][1] in preview
                match=re.search(r'archive_handle=([a-f0-9-]+)',preview)
                assert match, "Bash preview has no real archive handle"
                state['id']=match[1]
                name,args='tracepocket_archive_query',{'query':state['chosen'][0],'archive_handle':state['id']}
            else:
                quote=json.dumps(tool_msgs[-1]['content'])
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
    patch=t/'fixture.yml'
    patch.write_text(json.dumps([
      {'insert':[{'id':'tp-fixture-provider','name':'@deepseek-ai/dsh-llm-pi-ai/provider','config':
        {'provider':'tp-fixture','api':'openai-completions','baseURL':f'http://127.0.0.1:{server.server_port}/v1',
         'apiKeyEnv':'TP_FIXTURE_API_KEY','models':[{'id':'agentzip-fixture','name':'Fixture','contextWindow':32768,'maxTokens':512}]}}]},
      {'id':'session-title-llm','disabled':True},
      {'id':'agent-default-model','config':{'provider':'tp-fixture','model':'agentzip-fixture'}}
    ]))
    r=pathlib.Path(os.environ.get('TP_DSH_CLOUD_ROOT',str(dsh.parent.parent.parent))).resolve()
    env={**os.environ,'HOME':str(a),'DSH_HOME':str(a/'dsh'),'XDG_DATA_HOME':str(a/'data'),
         'XDG_CACHE_HOME':str(a/'cache'),'npm_config_cache':str(r/'npm-cache'),
         'npm_config_store_dir':str(r/'pnpm-store'),'TRACEPOCKET_ENABLE':'1','AGENTZIP_DAEMON_BIN':str(daemon),
         'TMPDIR':str(tmp),'NO_PROXY':'localhost,127.0.0.1','no_proxy':'localhost,127.0.0.1',
         'TP_FIXTURE_API_KEY':'local-fixture-not-a-secret'}
    for key in ('all_proxy','ALL_PROXY'): env.pop(key,None)
    def cmd(*args):
        print("DSH_STEP", " ".join(args[:4]), file=sys.stderr, flush=True)
        x=subprocess.run([str(dsh),*args],cwd=w,env=env,capture_output=True,text=True,timeout=65)
        assert x.returncode==0,x.stdout[-5000:]+x.stderr[-5000:]
        return x.stdout
    cmd('--profile','tp-smoke','--from-default-profile','headless','--dump-config')
    cmd('plugin','--profile','tp-smoke','add',str(root/'dsh'))
    assert 'id: tracepocket-dsh' in cmd('--profile','tp-smoke','--dump-config')
    run=cmd('--profile','tp-smoke','--patch',str(patch),'--json','Run the synthetic CI fixture one time and recover the withheld release proof.')
    server.shutdown()
    assert state['turns']==3 and state['quote'] and not state['preview_contains_nonce'],(state,run[-5000:])
    assert 'VERIFIED '+state['chosen'][1] in run,run[-2000:]
    assert (w/'executions').read_text()=='once\n'
    assert not list(tmp.glob('azpi-*')),list(tmp.glob('azpi-*'))
    cmd('plugin','--profile','tp-smoke','remove','tracepocket-dsh')
    assert 'id: tracepocket-dsh' not in cmd('--profile','tp-smoke','--dump-config')
    print(json.dumps({'install':True,'uninstall':True,'provider_requests':state['turns'],'bash_executions':1,
       'exact_archive_line':True,'nonce_in_initial_preview':False,'temporary_archive_from_fixture_left_over':False,
       'installed_entrypoint':'native DSH bundle','model':'local scripted provider'}))
