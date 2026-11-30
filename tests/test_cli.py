import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def run_cli(self, name, *args):
        return subprocess.run([sys.executable, '-m', 'retentionlock', name,
                               '--policy', str(ROOT/'examples/policy.json'),
                               '--snapshot', str(ROOT/'examples'/('regression.json' if name=='compare' else 'healthy.json')),
                               '--as-of','2026-11-30T13:00:00Z', *args], capture_output=True, text=True)

    def test_pass(self):
        r = self.run_cli('audit'); self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)['status'], 'pass')

    def test_compare(self):
        r = self.run_cli('compare', '--baseline', str(ROOT/'examples/healthy.json'))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(len(json.loads(r.stdout)['delta']['new']), 8)

    def test_sarif(self):
        r = self.run_cli('compare', '--baseline', str(ROOT/'examples/healthy.json'), '--format', 'sarif')
        self.assertEqual(r.returncode, 1)
        d = json.loads(r.stdout)
        self.assertEqual(d['version'], '2.1.0')
        self.assertEqual(len(d['runs'][0]['tool']['driver']['rules']), 21)
        self.assertEqual(len(d['runs'][0]['results']), 8)

    def test_invalid(self):
        r = self.run_cli('audit', '--as-of', 'bad'); self.assertEqual(r.returncode, 2)
        self.assertFalse(r.stdout)

    def test_missing_file(self):
        r = self.run_cli('audit', '--snapshot', 'missing.json'); self.assertEqual(r.returncode, 2)

    def test_version(self):
        r = subprocess.run([sys.executable,'-m','retentionlock','--version'], capture_output=True,text=True)
        self.assertEqual(r.stdout.strip(),'1.0.0')

    def test_in_process(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from retentionlock.cli import main
        base = ['--policy',str(ROOT/'examples/policy.json'),'--snapshot',str(ROOT/'examples/healthy.json'),'--as-of','2026-11-30T13:00:00Z']
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
            self.assertEqual(main(['audit',*base]),0)
            self.assertEqual(json.loads(out.getvalue())['status'],'pass')
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main(['audit',*base,'--as-of','bad']),2)
            self.assertEqual(main(['audit',*base,'--snapshot','missing']),2)
            self.assertEqual(main(['compare',*base,'--snapshot',str(ROOT/'examples/regression.json'),'--baseline',str(ROOT/'examples/healthy.json')]),1)
            self.assertEqual(main(['compare',*base,'--snapshot',str(ROOT/'examples/regression.json'),'--baseline',str(ROOT/'examples/healthy.json'),'--format','sarif']),1)
