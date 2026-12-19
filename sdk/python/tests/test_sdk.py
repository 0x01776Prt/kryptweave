import base64
import json
from pathlib import Path
import unittest
import kryptweave as kw

V = json.loads((Path(__file__).resolve().parents[3] / 'fixtures/interop/vectors.json').read_text())
def raw(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

class SDKTests(unittest.TestCase):
    def test_vectors(self):
        for v in V['vectors']:
            k=kw.import_key(v['key']); p=raw(v['plaintext']); c=v['context']
            self.assertEqual(kw.export_key(k),v['key'])
            self.assertEqual(kw.open(v['envelope'],key=k,context=c),p)
            self.assertEqual(kw.hash_data(p),v['sha3'])
            e=kw.seal(p,key=k,context=c)
            self.assertEqual(kw.open(e,key=k,context=c),p)
            self.assertNotEqual(kw.seal(p,key=k,context=c),e)
    def test_rejections(self):
        v=V['vectors'][1]; k=kw.import_key(v['key']); c=v['context']; p=v['envelope'].split('.')
        malformed=[v['envelope']+'=', v['envelope']+'.x', v['envelope'].replace('kws1','kwq1'), v['envelope'].replace(p[1],p[1]+'\n'),v['envelope'].replace(p[3],p[3][:-1]+'B')]
        for i in range(1,4):
            q=p.copy(); q[i]=('B' if q[i][0]=='A' else 'A')+q[i][1:]; malformed.append('.'.join(q))
        for e in malformed:
            with self.assertRaises(ValueError):kw.open(e,key=k,context=c)
        with self.assertRaises(ValueError):kw.open(v['envelope'],key=kw.generate_key(),context=c)
        with self.assertRaises(ValueError):kw.open(v['envelope'],key=k,context='wrong')
        with self.assertRaises(ValueError):kw.import_key(v['key']+'=')
        for c in ('','a'*1025,'\ud800'):
            with self.assertRaises(ValueError):kw.seal(b'',key=k,context=c)
    def test_bounds(self):
        k=kw.generate_key(); c='é'*512; data=b'\x00'*(16*1024*1024)
        self.assertEqual(kw.open(kw.seal(data,key=k,context=c),key=k,context=c),data)
        with self.assertRaises(ValueError):kw.seal(data+b'x',key=k,context=c)
    def test_password(self):
        p=V['password']; self.assertTrue(kw.verify_password(p['value'],p['record']))
        self.assertFalse(kw.verify_password('wrong',p['record']))
        self.assertFalse(kw.verify_password(p['value'],p['record']+'='))
        self.assertFalse(kw.verify_password('\ud800',p['record']))
        a=kw.hash_password(p['value']); self.assertNotEqual(a,p['record']); self.assertTrue(kw.verify_password(p['value'],a))
    def test_kdf_busy(self):
        with kw._KDF_LOCK:
            with self.assertRaises(RuntimeError):kw.hash_password('synthetic')
