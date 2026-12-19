"""Cross-runtime regression harness; only synthetic public fixture material."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'sdk/python'))
import kryptweave as kw

def raw(s):return base64.urlsafe_b64decode(s+'='*(-len(s)%4))
def run(cmd, request, cwd=ROOT):
    return json.loads(subprocess.run(cmd,input=json.dumps(request),text=True,stdout=subprocess.PIPE,check=True,cwd=cwd,timeout=120).stdout)

def main():
    vectors=json.loads((ROOT/'fixtures/interop/vectors.json').read_text())['vectors']
    cases=[{k:v[k] for k in ('key','context','plaintext')}|{'id':v['name']} for v in vectors]
    node=os.environ.get('KW_NODE','node')
    with tempfile.TemporaryDirectory(prefix='kw-interop-') as tmp:
        go=Path(tmp)/'interop'
        subprocess.run(['go','build','-o',str(go),'./internal/interop'],cwd=ROOT/'sdk/go',check=True,timeout=120)
        def execute(engine,mode,items):
            if engine=='python':
                if mode=='seal':return [v|{'envelope':kw.seal(raw(v['plaintext']),key=kw.import_key(v['key']),context=v['context'])} for v in items]
                for v in items:
                    if kw.open(v['envelope'],key=kw.import_key(v['key']),context=v['context'])!=raw(v['plaintext']):raise RuntimeError('interop mismatch')
                return len(items)
            cmd=[str(go)] if engine=='go' else [node,'tools/interop-node.mjs']
            return run(cmd,dict(mode=mode,cases=items,engine=engine))
        engines=('node','python','go','web')
        for writer in engines:
            encrypted=execute(writer,'seal',cases)
            if len(encrypted)!=len(cases):raise RuntimeError('incomplete writes')
            for reader in engines:
                if execute(reader,'open',encrypted)!=len(cases):raise RuntimeError('incomplete reads')
                print(f'[PASS] {writer:6s} -> {reader:6s} ({len(cases)} payloads)',flush=True)
        # Cross-check randomized Node and Python password records without putting secrets in args.
        p='synthetic-password-İ🔐'; rec=kw.hash_password(p)
        script='''import fs from 'node:fs'; import {verifyPassword,hashPassword} from './src/index.mjs'; const {p,r}=JSON.parse(fs.readFileSync(0,'utf8')); if(!await verifyPassword(p,r))throw Error('password mismatch'); console.log(JSON.stringify(await hashPassword(p)));'''
        node_rec=run([node,'--input-type=module','-e',script],{'p':p,'r':rec})
        if not kw.verify_password(p,node_rec):raise RuntimeError('password mismatch')
        print('[PASS] kwp1 Python <-> Node (two directions)')
        print('48 kws1 round trips across 4 engines; 2 kwp1 cross-verifications. Synthetic fixtures only.')
if __name__=='__main__':main()
