"""Check kernel limits from outside the sandbox, without stressing the host."""
import ctypes
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

BIN = Path(sys.argv.pop(1)).resolve()


def mask_dependency(path, stand_in=None):
    # Only this controller and its descendants see the missing dependency.
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(0x10000000 | 0x20000):  # CLONE_NEWUSER | CLONE_NEWNS
        raise OSError(ctypes.get_errno(), 'unshare')
    Path('/proc/self/setgroups').write_text('deny')
    Path('/proc/self/uid_map').write_text(f'{uid} {uid} 1')
    Path('/proc/self/gid_map').write_text(f'{gid} {gid} 1')
    if libc.mount(None, b'/', None, 0x40000 | 0x4000, None):  # MS_PRIVATE | MS_REC
        raise OSError(ctypes.get_errno(), 'private mounts')
    if stand_in is not None:
        if libc.mount(os.fsencode(stand_in), os.fsencode(path), None, 0x1000, None):  # MS_BIND
            raise OSError(ctypes.get_errno(), 'replace dependency')
    elif libc.mount(b'tmpfs', os.fsencode(path), b'tmpfs', 0, b'size=1m'):
        raise OSError(ctypes.get_errno(), 'mask dependency')


def descendants(pid):
    for task in Path(f'/proc/{pid}/task').iterdir():
        for child in (task / 'children').read_text().split():
            process = Path('/proc') / child
            yield process
            yield from descendants(child)


class ResourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.project = self.tmp / 'project'
        self.project.mkdir()
        (self.project / 'source.txt').write_text('fixture')
        self.env = dict(os.environ, XDG_STATE_HOME=str(self.tmp / 'state'),
                        DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent')

    def cli(self, *args, setup=None, ok=True, prefix=()):
        result = subprocess.run([*prefix, BIN, *map(str, args)], env=self.env, preexec_fn=setup,
                                capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode == 0, ok, (result.stdout, result.stderr))
        return json.loads(result.stdout.rstrip('\n').rpartition('\n')[2])

    def policy(self, rules):
        # The endpoint refuses a state directory others can open, whatever the caller's umask.
        (self.tmp / 'state/agentproof').mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.tmp / 'state/agentproof/policy.json').write_text(json.dumps(rules))

    def test_limits_cover_the_process_tree_but_not_the_controller(self):
        policy = self.cli('policy')
        with subprocess.Popen([BIN, 'run', self.project, '/usr/bin/sh', '-ec',
                               'sleep 20 & sleep 20 & wait'], env=self.env,
                              stdout=subprocess.PIPE, text=True) as run:
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if run.poll() is not None:
                        self.fail(f'Controller exited early: {run.stdout.read()}')
                    try:
                        sleepers = [p for p in descendants(run.pid) if (p / 'comm').read_text().strip() == 'sleep']
                    except FileNotFoundError:  # short-lived setup helper exited
                        continue
                    if len(sleepers) == 2:
                        break
                    time.sleep(0.025)
                else:
                    self.fail('Protected children did not start')
                groups = {(p / 'cgroup').read_text().strip() for p in sleepers}
                self.assertEqual(len(groups), 1)
                group = groups.pop()
                self.assertTrue(group.startswith('0::/'), group)
                self.assertNotEqual(group, Path(f'/proc/{run.pid}/cgroup').read_text().strip())
                scope = Path('/sys/fs/cgroup') / group.removeprefix('0::/')
                quota, period = map(int, (scope / 'cpu.max').read_text().split())
                self.assertEqual(quota * 100, policy['cpu_percent'] * period)
                self.assertEqual(int((scope / 'memory.max').read_text()), policy['memory_mib'] * 1024**2)
                self.assertEqual(int((scope / 'memory.swap.max').read_text()), 0)
                self.assertEqual(int((scope / 'pids.max').read_text()), policy['tasks'])
            finally:
                for session in self.cli('list'):
                    if session['state'] in ('starting', 'running'):
                        self.cli('stop', session['id'])
            self.assertEqual(json.loads(run.communicate(timeout=5)[0])['state'], 'stopped')

    def test_missing_manager_or_unverifiable_limits_block_launch(self):
        for path in (f'/run/user/{os.getuid()}', '/sys/fs/cgroup'):
            with self.subTest(masked=path):
                result = self.cli('run', self.project, '/usr/bin/true', setup=lambda: mask_dependency(path))
                self.assertEqual(result['state'], 'failed', result)
                self.assertIn('cgroup', result['message'])
                self.assertFalse(any(e['session'] == result['id'] and e['outcome'] == 'protected'
                                     for e in self.cli('events')))

    def test_unavailable_vm_names_the_reason_and_the_fix(self):
        # A stand-in nobody may open replaces /dev/kvm for this controller only.
        denied = self.tmp / 'kvm'
        denied.touch(mode=0)
        no_kvm = lambda: mask_dependency('/dev/kvm', denied)
        fix = f'sudo usermod -aG kvm {pwd.getpwuid(os.getuid()).pw_name}'
        self.policy({'backend': 'vm'})
        refused = self.cli('create', self.project, '-', '/usr/bin/true', setup=no_kvm, ok=False)
        self.assertTrue(refused['error'].startswith('Disposable VM unavailable: '), refused)
        self.assertIn('/dev/kvm', refused['error'])
        self.assertEqual(refused['fix'], fix)
        self.assertEqual(self.cli('list'), [])
        # A session created before the policy moved to the VM tier stops at launch with the same answer.
        self.policy({})
        session = self.cli('create', self.project, '-', '/usr/bin/true')
        self.policy({'backend': 'vm'})
        paused = self.cli('attach', session['id'], setup=no_kvm)
        self.assertEqual((paused['state'], paused['fix']), ('paused', fix))
        self.assertIn('/dev/kvm', paused['message'])
        self.assertFalse(any(e['session'] == session['id'] and e['outcome'] == 'protected'
                             for e in self.cli('events')))

    def test_blocked_user_namespaces_are_explained_before_anything_is_copied(self):
        # Inside this wrapper the kernel refuses every further user namespace.
        blocked = (shutil.which('bwrap'), '--unshare-user', '--disable-userns', '--dev-bind', '/', '/')
        refused = self.cli('create', self.project, '-', '/usr/bin/true', prefix=blocked, ok=False)
        self.assertTrue(refused['error'].startswith('Sandbox unavailable: '), refused)
        self.assertIn('user namespaces', refused['error'])
        self.assertIn('Creating new namespace failed', refused['error'])
        self.assertEqual(self.cli('list'), [])
        failed = self.cli('run', self.project, '/usr/bin/true', prefix=blocked)
        self.assertEqual(failed['state'], 'failed')
        self.assertIn('user namespaces', failed['message'])


if __name__ == '__main__':
    unittest.main()
