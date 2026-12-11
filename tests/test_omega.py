import tempfile
import hashlib
import json
import unittest
from pathlib import Path
from omega.__main__ import connect, register, enqueue, run_one, inspect, status

class OmegaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)/'project'; self.root.mkdir()
        self.db = connect(Path(self.tmp.name)/'state.db'); self.addCleanup(self.db.close)
        register(self.db,'demo',self.root)
    def test_inventory(self):
        (self.root/'package.json').write_text('{}')
        enqueue(self.db,'demo','inventory')
        result = run_one(self.db)
        self.assertEqual(result['state'],'done')
        self.assertIn('package.json',result['result']['manifests_detected'])
    def test_duplicate_queue(self):
        self.assertTrue(enqueue(self.db,'demo','inventory'))
        self.assertFalse(enqueue(self.db,'demo','inventory'))
    def test_bad_python(self):
        (self.root/'bad.py').write_text('def broken(:\n')
        enqueue(self.db,'demo','python-check')
        self.assertEqual(run_one(self.db)['state'],'failed')
    def test_good_python(self):
        (self.root/'good.py').write_text('print(1)')
        self.assertTrue(inspect(self.root,'python-check')['pass'])
    def test_not_executed(self):
        (self.root/'good.py').write_text('raise RuntimeError("never executed")')
        self.assertTrue(inspect(self.root,'python-check')['pass'])
    def test_ignore_dependencies(self):
        p=self.root/'node_modules'; p.mkdir(); (p/'bad.py').write_text('invalid !')
        (self.root/'good.py').write_text('x=1')
        self.assertEqual(inspect(self.root,'python-check')['python_checked'],1)
    def test_empty_is_not_python_pass(self):
        self.assertFalse(inspect(self.root,'python-check')['pass'])
    def test_invalid_operation(self):
        with self.assertRaises(ValueError): enqueue(self.db,'demo','shell')
    def test_priority(self):
        enqueue(self.db,'demo','inventory',1); enqueue(self.db,'demo','python-check',9)
        self.assertEqual(run_one(self.db)['result']['kind'],'python-check')
    def test_adaptive_priority(self):
        enqueue(self.db,'demo','python-check'); run_one(self.db)
        enqueue(self.db,'demo','inventory',5); enqueue(self.db,'demo','python-check',5)
        self.assertEqual(run_one(self.db)['result']['kind'],'python-check')
    def test_hidden_metadata_does_not_fail_python(self):
        (self.root/'.gitignore').write_text('build/')
        (self.root/'good.py').write_text('x=1')
        self.assertTrue(inspect(self.root,'python-check')['pass'])
    def test_retry_explicit(self):
        enqueue(self.db,'demo','python-check'); run_one(self.db)
        (self.root/'fixed.py').write_text('x=1'); enqueue(self.db,'demo','python-check')
        self.assertEqual(run_one(self.db)['state'],'done')
        self.assertEqual(len(status(self.db)),2)
    def test_symlink(self):
        outside=self.root.parent/'outside.py'; outside.write_text('broken !')
        try: (self.root/'linked.py').symlink_to(outside)
        except OSError: self.skipTest('symlink not available')
        self.assertEqual(inspect(self.root,'python-check')['python_checked'],0)
    def integrity_manifest(self, name='good.py'):
        (self.root/name).write_text('x=1',encoding='utf-8')
        digest=hashlib.sha256((self.root/name).read_bytes()).hexdigest()
        data={'schema':'nuika-factory-control-v1','source_root':'.',
              'files':[{'path':name,'sha256':digest}],
              'gates':[{'name':'android_runtime','evidence':'runtime.log'}]}
        (self.root/'project.json').write_text(json.dumps(data),encoding='utf-8')
        return data
    def test_integrity_valid_is_only_byte_integrity(self):
        self.integrity_manifest()
        (self.root/'runtime.log').write_text('PASS',encoding='utf-8')
        enqueue(self.db,'demo','integrity')
        result=run_one(self.db)
        self.assertEqual(result['state'],'done')
        self.assertEqual(result['result']['scope'],'byte-integrity-only')
        self.assertEqual(result['result']['files'][0]['status'],'VERIFICADO')
        self.assertEqual(result['result']['gates'][0]['acceptance'],'PENDIENTE_VALIDACION')
    def test_integrity_detects_tampering_and_keeps_history(self):
        self.integrity_manifest()
        enqueue(self.db,'demo','integrity'); first=run_one(self.db)
        (self.root/'good.py').write_text('x=2',encoding='utf-8')
        enqueue(self.db,'demo','integrity'); second=run_one(self.db)
        self.assertEqual(first['state'],'done')
        self.assertEqual(second['state'],'failed')
        self.assertEqual(second['result']['files'][0]['status'],'ALTERADO')
        self.assertEqual(len(status(self.db)),2)
        self.assertNotEqual(first['result']['fingerprint'],second['result']['fingerprint'])
    def test_integrity_rejects_escape_and_symlink(self):
        data=self.integrity_manifest()
        data['files'][0]['path']='../outside.py'
        (self.root/'project.json').write_text(json.dumps(data),encoding='utf-8')
        self.assertFalse(inspect(self.root,'integrity')['pass'])
        outside=self.root.parent/'outside.py'; outside.write_text('x=1')
        try: (self.root/'link.py').symlink_to(outside)
        except OSError: self.skipTest('symlink not available')
        data['files'][0]['path']='link.py'
        (self.root/'project.json').write_text(json.dumps(data),encoding='utf-8')
        self.assertFalse(inspect(self.root,'integrity')['pass'])
    def test_integrity_missing_or_duplicated_manifest(self):
        self.assertFalse(inspect(self.root,'integrity')['pass'])
        data=self.integrity_manifest()
        data['files'].append(dict(data['files'][0]))
        (self.root/'project.json').write_text(json.dumps(data),encoding='utf-8')
        self.assertFalse(inspect(self.root,'integrity')['pass'])

if __name__=='__main__': unittest.main()
