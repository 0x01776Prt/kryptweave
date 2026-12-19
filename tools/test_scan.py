import tempfile
import unittest
from pathlib import Path
from scan import scan

class ScanTests(unittest.TestCase):
    def test_inventory_and_exclusions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'app.py').write_text('import hashlib\nhashlib.sha256(b"demo")\n# RSA\n')
            (root / 'node_modules').mkdir()
            (root / 'node_modules' / 'dep.js').write_text('RSA')
            (root / 'secret.txt').write_text('RSA')
            findings = scan(root)['findings']
            self.assertEqual([(x['line'], x['algorithm']) for x in findings], [(2, 'SHA-256'), (3, 'RSA')])
            self.assertTrue(all('demo' not in str(x) for x in findings))

if __name__ == '__main__':
    unittest.main()
