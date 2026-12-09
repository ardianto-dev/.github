import json
import shutil
import tempfile
import unittest
from pathlib import Path
from scripts.validate import validate
ROOT=Path(__file__).resolve().parents[1]

class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.r=Path(self.tmp.name)/'repo'
        shutil.copytree(ROOT,self.r,ignore=shutil.ignore_patterns('.git','__pycache__','.venv'))
    def append(self,p,s):
        with (self.r/p).open('a',encoding='utf-8') as f: f.write(s)
    def workflow(self,change):
        p=self.r/'.github/workflows/validate.yml'; d=json.loads(p.read_text()); change(d); p.write_text(json.dumps(d))
    def test_baseline(self): self.assertEqual(validate(self.r),[])
    def test_missing(self):
        (self.r/'SECURITY.md').unlink(); self.assertTrue(any('Missing:' in e for e in validate(self.r)))
    def test_broken_link(self):
        self.append('README.md','\n[bad](absent.md)\n'); self.assertTrue(any('Broken/escaping' in e for e in validate(self.r)))
    def test_escape_link(self):
        self.append('README.md','\n[bad](../outside)\n'); self.assertTrue(any('Broken/escaping' in e for e in validate(self.r)))
    def test_insecure_link(self):
        self.append('README.md','\n[bad](http://example.com)\n'); self.assertTrue(any('Non-HTTPS' in e for e in validate(self.r)))
    def test_svg_script(self):
        p=self.r/'profile/assets/logo.svg'; p.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><script/></svg>'); self.assertTrue(any('Unsupported SVG' in e for e in validate(self.r)))
    def test_bad_yaml(self):
        (self.r/'.github/ISSUE_TEMPLATE/config.yml').write_text('{'); self.assertTrue(any('Expected JSON-compatible' in e for e in validate(self.r)))
    def test_write_permission(self):
        self.workflow(lambda d:d['permissions'].update(contents='write')); self.assertTrue(any('Unexpected workflow' in e for e in validate(self.r)))
    def test_unpinned_action(self):
        self.workflow(lambda d:d['jobs']['validate']['steps'][0].update(uses='actions/checkout@v6')); self.assertTrue(any('Unpinned' in e for e in validate(self.r)))
    def test_credentials(self):
        self.workflow(lambda d:d['jobs']['validate']['steps'][0]['with'].update({'persist-credentials':True})); self.assertTrue(any('credentials persisted' in e for e in validate(self.r)))
    def test_secret_pattern(self):
        self.append('README.md','\n'+'ghp_'+'A'*30+'\n'); self.assertTrue(any('Possible secret' in e for e in validate(self.r)))
    def test_env(self):
        (self.r/'.env').write_text('TEST=example'); self.assertTrue(any('Environment file' in e for e in validate(self.r)))
    def test_unsafe_event(self):
        self.workflow(lambda d:d['on'].update(pull_request_target={})); self.assertTrue(any('Unexpected workflow' in e for e in validate(self.r)))
