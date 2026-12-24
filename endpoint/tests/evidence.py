"""Exercise the offline CLI, including collection from a real protected demo."""
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from cryptography.hazmat.primitives.serialization import load_pem_private_key

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support

BIN = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else None
CLI = Path(__file__).resolve().parents[1] / 'evidence.py'
POLICY = 'a' * 64


def event(action, outcome, **fields):
    return dict(time='2025-03-17T12:01:03.000004Z', endpoint='pc.example', employee=1000,
                agent='AgentProof Demo', session='b' * 32, policy=POLICY, action=action,
                outcome=outcome, path='', reviewer=None) | fields


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.private = self.home / 'signing.pem'
        self.public = self.home / 'reviewer.pem'
        self.bundle = self.home / 'bundle.json'
        self.key = self.cli('keygen', '--private-key', self.private, '--public-key', self.public)

    def cli(self, *args, data=None, ok=True):
        proc = subprocess.run([sys.executable, CLI, *args], input=data, capture_output=True,
                              encoding='utf-8', timeout=10)
        if not ok:
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, '')
            self.assertNotIn('Traceback', proc.stderr)
            return json.loads(proc.stderr)['error']
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def export(self, events, *args, ok=True):
        return self.cli('export', '--private-key', self.private, '--output', self.bundle, *args,
                        data=json.dumps(events), ok=ok)

    def verify(self, *args, key=None, ok=True):
        return self.cli('verify', '--public-key', key or self.public, '--input', self.bundle,
                        *args, ok=ok)

    def test_keys_are_private_and_never_replaced(self):
        originals = (self.private.read_bytes(), self.public.read_bytes())
        if os.name == 'posix':
            self.assertEqual(self.private.stat().st_mode & 0o777, 0o600)
            self.private.chmod(0o644)
            self.export([event('launch', 'protected')], ok=False)
        else:
            support.private_acl(self, self.private)
            support.acl(self.private, 'S-1-1-0', 'R')
            self.export([event('launch', 'protected')], ok=False)
            self.assertFalse(self.bundle.exists())
        for private, public in [(self.private, self.home / 'new.pub'),
                                (self.home / 'new.pem', self.public)]:
            self.cli('keygen', '--private-key', private, '--public-key', public, ok=False)
        self.assertEqual((self.private.read_bytes(), self.public.read_bytes()), originals)
        self.assertFalse((self.home / 'new.pem').exists())
        self.assertFalse((self.home / 'new.pub').exists())

    def test_finding_leaves_without_its_local_names(self):
        found = event('config_finding', 'danger', session='config', policy='config', scope='project', family='mcp',
                      sha256='d' * 64, rules=['M3'], root='/home/me/shop', entry='mcpServers.payroll', object='mcp',
                      name='payroll', path='/home/me/shop/.mcp.json')
        self.export([found])
        self.verify()
        text = self.bundle.read_text(encoding='utf-8')
        self.assertNotIn('payroll', text)
        self.assertNotIn('shop', text)

    def test_model_traffic_events_leave_without_local_names(self):
        self.export([event('hidden_text', 'removed', count=3),
                     event('mcp_tool', 'hidden', tool='mcp__payroll__read', rules=['TOOL_POISONING', 'CISCO:MCP-1.2']),
                     event('intervention', 'denied', kind='phrase', count=1, automatic=False, reviewer=1000),
                     event('intervention', 'allowed', kind='space', count=1, automatic=False, reviewer=1000),
                     event('config_finding', 'unreviewed', session='config', policy='config', scope='project',
                           family='document', sha256='d' * 64, rules=['DOC_WHITE'], path='/home/me/shop/a.docx')])
        self.assertEqual(self.verify()['outcomes']['mcp_tool.hidden'], 1)
        text = self.bundle.read_text(encoding='utf-8')
        self.assertNotIn('payroll', text)
        self.assertNotIn('a.docx', text)

    def test_wrong_key_tamper_and_policy_mismatch(self):
        events = [event('git_push', 'denied'), event('session', 'failed')]
        self.export(events, '--expected-policy', 'c' * 64, ok=False)
        self.assertFalse(self.bundle.exists())
        self.export(events)
        self.verify('--expected-policy', 'd' * 64, ok=False)
        other = self.home / 'other.pub'
        self.cli('keygen', '--private-key', self.home / 'other.pem', '--public-key', other)
        self.verify(key=other, ok=False)
        signed = json.loads(self.bundle.read_bytes())
        signed['payload']['events'][0]['action'] = 'git_metadata'
        self.bundle.write_text(json.dumps(signed))
        self.assertIn('signature', self.verify(ok=False))
        # Even a valid signature must not allow an unrecognized event field.
        signed['payload']['events'][0]['prompt'] = 'secret'
        key = load_pem_private_key(self.private.read_bytes(), password=None)
        message = json.dumps(signed['payload'], sort_keys=True, separators=(',', ':')).encode()
        signed['signature'] = base64.b64encode(key.sign(message)).decode()
        self.bundle.write_text(json.dumps(signed))
        self.assertNotIn('secret', self.verify(ok=False))

    def test_malformed_data_cannot_be_signed(self):
        proposal = event('workspace', 'proposed', count=1, files={'edit': 1})
        future = datetime.now(timezone.utc) + timedelta(days=1)
        for change in [dict(employee=True), dict(reviewer='root'), dict(agent='/home/alice/tool'),
                       dict(session='bad'), dict(policy='x' * 64), dict(endpoint=None),
                       dict(time='2025-02-29T00:00:00.000000Z'), dict(time='not a date'),
                       dict(time=future.strftime('%Y-%m-%dT%H:%M:%S.%fZ')),
                       dict(action='unexpected'), dict(outcome='denied'), dict(path=5),
                       dict(count=-1), dict(files={'edit': True}), dict(files={'secret': 1}),
                       dict(files={'delete': 2}), dict(selected=1), dict(prompt='secret')]:
            with self.subTest(change=change):
                self.export([proposal | change], ok=False)
        for data in ['{}', '[]', 'null', '[42]', '[', '[{"action":"a","action":"b"}]']:
            self.cli('export', '--private-key', self.private, '--output', self.bundle, data=data, ok=False)
        self.assertFalse(self.bundle.exists())

    def test_configuration_audit_retains_hash_not_paths(self):
        data = event('trust', 'trust', session='config', policy='config', scope='project', reviewer=1000,
                     root='/private', path='/private/AGENTS.md', entry='/private/server',
                     family='instructions', sha256='d' * 64, rules=[])
        self.export([data])
        self.assertNotIn('/private', self.bundle.read_text())
        self.assertIn('d' * 64, self.bundle.read_text())
        self.assertEqual(self.verify()['outcomes']['trust.trust'], 1)

    def test_optional_counts_and_mixed_policies(self):
        events = [event('session', 'conflict', reviewer=1000),
                  event('review', 'selected', selected=2, rejected=3, reviewer=1000),
                  event('workspace', 'proposed', count=5), event('git_metadata', 'denied'),
                  event('inference', 'proposed'),
                  event('session', 'interrupted', session='c' * 32, policy='1' * 64)]
        self.export(events)
        summary = self.verify()
        self.assertEqual(summary['denied'], 1)
        self.assertEqual(summary['proposed'], 5)
        self.assertEqual(summary['approved'], 2)
        self.assertEqual(summary['rejected'], 3)
        self.assertEqual(summary['committed'], 0)
        self.assertEqual(summary['conflicts'], 1)
        self.assertEqual(summary['interrupted'], 1)
        self.assertEqual(summary['outcomes']['inference.proposed'], 1)
        self.verify('--expected-policy', POLICY, ok=False)
        self.bundle.unlink()
        self.export([event('review', 'rejected', reviewer=1000), event('workspace', 'proposed')])
        summary = self.verify()
        self.assertIsNone(summary['proposed'])
        self.assertIsNone(summary['rejected'])

    @unittest.skipUnless(BIN, 'requires the endpoint executable')
    def test_real_demo_export_and_review(self):
        state = {'LOCALAPPDATA' if sys.platform == 'win32' else 'XDG_STATE_HOME': str(self.home)}
        # macOS runs each demonstration in a Virtualization.framework guest: allow for its boot.
        slow = sys.platform == 'darwin'

        def endpoint(*args):
            proc = subprocess.run([BIN, *args], env=dict(os.environ, **state),
                                  capture_output=True, timeout=120 if slow else (90 if sys.platform == 'win32' else 20))
            self.assertEqual(proc.returncode, 0, proc.stdout[:400])
            return proc.stdout

        def proposal(kind):
            run = json.loads(endpoint('demo', kind, 'part-0'))
            deadline = time.monotonic() + (120 if slow else (60 if sys.platform == 'win32' else 15))
            while run['state'] in ('starting', 'running') and time.monotonic() < deadline:
                time.sleep(0.025)
                run = json.loads(endpoint('show', run['id']))
            self.assertEqual(run['state'], 'review', run.get('message'))
            return run

        refused = proposal('delete')
        endpoint('decide', refused['id'], refused['revision'])
        accepted = proposal('edit')
        path = accepted['changes'][0]['path']
        endpoint('decide', accepted['id'], accepted['revision'], path)
        policy = json.loads(endpoint('policy'))['version']
        raw = endpoint('events').decode('utf-8')
        self.assertIn(path, raw)
        exported = self.cli('export', '--private-key', self.private, '--output', self.bundle,
                            '--expected-policy', policy, data=raw)
        summary = self.verify('--expected-policy', policy)
        self.assertEqual(summary, exported)
        self.assertEqual(summary['key_sha256'], self.key['key_sha256'])
        self.assertEqual(summary['denied'], 1)
        total = len(refused['changes']) + len(accepted['changes'])
        self.assertEqual(summary['proposed'], total)
        self.assertEqual(summary['approved'], 1)
        self.assertEqual(summary['committed'], 1)
        self.assertEqual(summary['rejected'], total - 1)
        text = self.bundle.read_text(encoding='utf-8')
        self.assertNotIn(path, text)
        self.assertNotIn('part-0', text)
        self.assertNotIn(str(self.home), text)
        self.assertNotIn('PRIVATE KEY', text)


if __name__ == '__main__':
    unittest.main()
