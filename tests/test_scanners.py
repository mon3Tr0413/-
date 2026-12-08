"""Run the public CLI entry points against inert temporary files."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PWSH = os.environ.get("NIKKE_TEST_PWSH") or shutil.which("pwsh")
CASE_FILES = {
    'matching': ('tinyget.20261207-121314.log', b' ' * 205135),
    'wrong-size': ('tinyget.20261207-121314.log', b' ' * 205134),
    'wrong-name': ('unrelated.20261207-121314.log', b' ' * 205135),
    'corrected-name': ('k2f.lua', b'not executable; synthetic fixture'),
}


class ScannerCliTests(unittest.TestCase):
    def run_suite(self, platform):
        for case, expected in [('matching', 1), ('wrong-size', 0), ('wrong-name', 0),
                               ('corrected-name', 2), ('nested', 0), ('no-launcher', 3),
                               ('old-config', 0), ('invalid-config', 3)]:
            with self.subTest(platform=platform, case=case), tempfile.TemporaryDirectory() as temp:
                temp = Path(temp)
                game = temp / 'game'
                report = temp / 'output'
                prefix = temp / 'prefix'
                tinyget = game / 'Launcher/log/tinyget'
                ioc_path = ROOT / 'ioc/iocs.json'
                if case != 'no-launcher':
                    tinyget.mkdir(parents=True)
                    folder = tinyget
                    if case == 'nested':
                        folder = tinyget / 'nested'
                        folder.mkdir()
                    name, content = CASE_FILES.get(case, CASE_FILES['matching'])
                    original = folder / name
                    original.write_bytes(content)
                if case in ('old-config', 'invalid-config'):
                    ioc = json.loads(ioc_path.read_text(encoding='utf-8'))
                    ioc.pop('official_manual_check')
                    ioc_path = temp / 'config.json'
                    ioc_path.write_text(json.dumps(ioc) if case == 'old-config' else '{', encoding='utf-8')
                if platform == 'python':
                    cmd = [sys.executable, str(ROOT / 'scripts/nikke_check.py'),
                           '--prefix', str(prefix), '--game-path', str(game),
                           '--out-dir', str(report), '--ioc', str(ioc_path)]
                else:
                    cmd = [PWSH, '-NoProfile', '-NonInteractive', '-File',
                           str(ROOT / 'scripts/Check-NikkeInfection.ps1'), '-GamePath', str(game),
                           '-OutDir', str(report), '-IocFile', str(ioc_path), '-NoPrompt']
                env = dict(os.environ, HOME=str(temp), TEMP=str(temp), TMP=str(temp),
                           APPDATA=str(temp), LOCALAPPDATA=str(temp),
                           XDG_CACHE_HOME=str(temp), XDG_CONFIG_HOME=str(temp),
                           XDG_DATA_HOME=str(temp), POWERSHELL_TELEMETRY_OPTOUT="1")
                if platform == 'powershell':
                    # Exercise fixture file reads without inspecting the runner's Windows host.
                    env.pop('OS', None)
                run = subprocess.run(cmd, cwd=ROOT, env=env, text=True, encoding='utf-8',
                                     capture_output=True, timeout=30)
                self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
                self.assertFalse(run.stderr, run.stderr)
                if case != 'no-launcher':
                    self.assertEqual(original.read_bytes(), content)
                if case == 'invalid-config':
                    self.assertFalse(report.exists())
                    continue
                results = list(report.glob('*.json'))
                self.assertEqual(len(results), 1, run.stdout)
                findings = json.loads(results[0].read_text(encoding='utf-8-sig'))['findings']
                hits = [f for f in findings if '符合官方公告' in
                        (f.get('message') or f.get('Message') or '')]
                self.assertEqual(len(hits), int(case == 'matching'))
                if hits:
                    self.assertEqual(hits[0].get('severity') or hits[0]['Severity'], 'MEDIUM')

    def test_linux_cli(self):
        self.run_suite('python')

    @unittest.skipUnless(PWSH, 'PowerShell 7 not installed')
    def test_powershell_cli(self):
        self.run_suite('powershell')


if __name__ == '__main__':
    unittest.main()
