"""Synthetic end-to-end verification of generated server adapters."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'sdk/python'))
import kryptweave as kw

NODE = os.environ.get('KW_NODE', 'node')
CLI = ROOT / 'bin/kryptweave.mjs'

def node(args, cwd, env=None, request=None):
    return json.loads(subprocess.run([NODE, *map(str, args)], cwd=cwd, env=env,
        input=None if request is None else json.dumps(request), text=True,
        stdout=subprocess.PIPE, check=True, timeout=30).stdout)

def main():
    with tempfile.TemporaryDirectory(prefix='kw-integration-smoke-') as tmp:
        project = Path(tmp).resolve()
        p = node([CLI, 'integrate', '.', '--stack=both'], project)
        node([CLI, 'integrate', '.', '--stack=both', '--apply', '--expect='+p['id']], project)
        (project / 'node_modules').mkdir()
        (project / 'node_modules/kryptweave').symlink_to(ROOT, target_is_directory=True)
        adapter = project / '.kryptweave-integration/fields_server.py'
        spec = importlib.util.spec_from_file_location('kw_generated_adapter', adapter)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        key = kw.export_key(kw.generate_key())
        previous = os.environ.pop('KRYPTWEAVE_DATA_KEY', None)
        try:
            try:
                module.encrypt_field('demo', 'tenant', 'record', 'email')
            except ValueError:
                pass
            else:
                raise RuntimeError('missing key accepted')
            os.environ['KRYPTWEAVE_DATA_KEY'] = key
            data = 'synthetic-İ🔐'
            enc = module.encrypt_field(data, 'tenant', 'record', 'email')
            code = """import fs from 'node:fs'; import {encryptField,decryptField} from './.kryptweave-integration/fields.server.mjs'; const p=JSON.parse(fs.readFileSync(0,'utf8')); if(decryptField(p.enc,'tenant','record','email').toString()!==p.data)throw Error('interop mismatch'); console.log(JSON.stringify(encryptField(p.data,'tenant','record','email')));"""
            out = node(['--input-type=module','-e',code], project, env=os.environ.copy(), request={'enc':enc,'data':data})
            if module.decrypt_field(out, 'tenant', 'record', 'email').decode() != data:
                raise RuntimeError('interop mismatch')
            for ids in [('other','record','email'),('tenant','record','email\n')]:
                try:
                    module.decrypt_field(out,*ids)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('wrong context accepted')
            print('[PASS] Generated Python -> Node and Node -> Python adapters; missing key and wrong context rejected.')
        finally:
            if previous is None:
                os.environ.pop('KRYPTWEAVE_DATA_KEY',None)
            else:
                os.environ['KRYPTWEAVE_DATA_KEY'] = previous

if __name__ == '__main__':
    main()
