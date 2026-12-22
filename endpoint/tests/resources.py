"""Check kernel limits from outside the sandbox, without stressing the host."""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support

WINDOWS = sys.platform == 'win32'
DARWIN = sys.platform == 'darwin'
if not WINDOWS:
    import pwd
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


if WINDOWS:
    from ctypes import wintypes

    KERNEL = ctypes.WinDLL('kernel32', use_last_error=True)
    NTDLL = ctypes.WinDLL('ntdll')
    for name, restype, argtypes in [
            ('OpenProcess', wintypes.HANDLE, [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]),
            ('CloseHandle', wintypes.BOOL, [wintypes.HANDLE]),
            ('GetCurrentProcess', wintypes.HANDLE, []),
            ('DuplicateHandle', wintypes.BOOL, [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                                ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, wintypes.BOOL,
                                                wintypes.DWORD]),
            ('IsProcessInJob', wintypes.BOOL, [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]),
            ('QueryInformationJobObject', wintypes.BOOL, [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                          wintypes.DWORD, ctypes.c_void_p]),
            ('GetActiveProcessorCount', wintypes.DWORD, [wintypes.WORD])]:
        getattr(KERNEL, name).restype, getattr(KERNEL, name).argtypes = restype, argtypes
    NTDLL.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                                ctypes.POINTER(wintypes.ULONG)]

    class HandleEntry(ctypes.Structure):
        _fields_ = [('HandleValue', wintypes.HANDLE), ('HandleCount', ctypes.c_size_t),
                    ('PointerCount', ctypes.c_size_t), ('GrantedAccess', wintypes.DWORD),
                    ('ObjectTypeIndex', wintypes.ULONG), ('HandleAttributes', wintypes.ULONG),
                    ('Reserved', wintypes.ULONG)]

    class BasicLimits(ctypes.Structure):
        _fields_ = [('PerProcessUserTimeLimit', ctypes.c_int64), ('PerJobUserTimeLimit', ctypes.c_int64),
                    ('LimitFlags', wintypes.DWORD), ('MinimumWorkingSetSize', ctypes.c_size_t),
                    ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wintypes.DWORD),
                    ('Affinity', ctypes.c_size_t), ('PriorityClass', wintypes.DWORD),
                    ('SchedulingClass', wintypes.DWORD)]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [('BasicLimitInformation', BasicLimits), ('IoInfo', ctypes.c_uint64 * 6),
                    ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                    ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]

    class CpuRate(ctypes.Structure):
        _fields_ = [('ControlFlags', wintypes.DWORD), ('CpuRate', wintypes.DWORD)]


def process_tree():
    return {pid: parent for pid, parent, _ in support.processes()}


def in_job(pid, job):
    process = KERNEL.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    result = wintypes.BOOL()
    try:
        return bool(KERNEL.IsProcessInJob(process, job, ctypes.byref(result)) and result)
    finally:
        KERNEL.CloseHandle(process)


def handles(process):
    size = 1 << 16
    while True:
        buffer, needed = ctypes.create_string_buffer(size), wintypes.ULONG()
        status = NTDLL.NtQueryInformationProcess(process, 51, buffer, size, ctypes.byref(needed))  # ProcessHandleInformation
        if status & 0xffffffff == 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH
            size = max(size * 2, needed.value)
            continue
        if status:
            return []
        count = ctypes.c_size_t.from_buffer(buffer).value
        return [entry.HandleValue for entry in (HandleEntry * count).from_buffer(buffer, 2 * ctypes.sizeof(ctypes.c_size_t))]


def protected_job(controller, members):
    """From outside the sandbox: the job object, held by the controller's tree, that contains every member."""
    parents = process_tree()
    holders, frontier = [], [controller]
    while frontier:
        pid = frontier.pop()
        holders.append(pid)
        frontier += [child for child, parent in parents.items() if parent == pid and child not in members]
    for holder in holders:
        process = KERNEL.OpenProcess(0x40 | 0x400, False, holder)  # PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION
        if not process:
            continue
        try:
            for value in handles(process):
                job = wintypes.HANDLE()
                if not KERNEL.DuplicateHandle(process, value, KERNEL.GetCurrentProcess(), ctypes.byref(job), 0, False,
                                              0x2):  # DUPLICATE_SAME_ACCESS
                    continue
                if all(in_job(member, job) for member in members):
                    return job
                KERNEL.CloseHandle(job)
        finally:
            KERNEL.CloseHandle(process)
    return None


def job_information(job, kind, structure):
    value = structure()
    if not KERNEL.QueryInformationJobObject(job, kind, ctypes.byref(value), ctypes.sizeof(value), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return value


class ResourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.project = self.tmp / 'project'
        self.project.mkdir()
        (self.project / 'source.txt').write_text('fixture')
        self.env = dict(os.environ, XDG_STATE_HOME=str(self.tmp / 'state'),
                        DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent')
        if WINDOWS:
            self.env = support.isolated_env(self.tmp)

    def cli(self, *args, setup=None, ok=True, prefix=()):
        result = subprocess.run([*prefix, BIN, *map(str, args)], env=self.env, preexec_fn=setup,
                                capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode == 0, ok, (result.stdout, result.stderr))
        return json.loads(result.stdout.rstrip('\n').rpartition('\n')[2])

    def policy(self, rules):
        # The endpoint refuses a state directory others can open, whatever the caller's umask.
        support.private_directory(self.tmp / 'state' / support.STATE_NAME)
        (self.tmp / 'state' / support.STATE_NAME / 'policy.json').write_text(json.dumps(rules))

    def absent_runner(self):
        """The endpoint in a helper directory without the VM runner: its preflight cannot succeed."""
        directory = self.tmp / 'isolated-bin'
        directory.mkdir()
        shutil.copy2(BIN, directory / BIN.name)
        for item in BIN.parent.iterdir():
            if item.name in (BIN.name, 'vm'):
                continue
            (directory / item.name).symlink_to(item)
        (directory / 'vm').mkdir()
        return directory / BIN.name

    def cli_binary(self, binary, *args, ok=True):
        result = subprocess.run([str(binary), *map(str, args)], env=self.env, capture_output=True, text=True,
                                timeout=30, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode == 0, ok, (result.stdout, result.stderr))
        return json.loads(result.stdout.rstrip('\n').rpartition('\n')[2])

    def test_limits_cover_the_process_tree_but_not_the_controller(self):
        policy = self.cli('policy')
        if WINDOWS:
            return self.windows_job_limits(policy)
        if DARWIN:
            return self.macos_vm_limits(policy)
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

    def macos_vm_limits(self, policy):
        # The guest enforces the limits inside its own kernel: the VM is sized from the policy and the
        # guest receives the task limit; the controller stays outside the guest.
        with subprocess.Popen([BIN, 'run', self.project, '/bin/sh', '-ec', 'sleep 20 & sleep 20 & wait'],
                              env=self.env, stdout=subprocess.PIPE, text=True) as run:
            try:
                spec = config = None
                deadline = time.monotonic() + 90
                root = self.tmp / 'state' / support.STATE_NAME
                while time.monotonic() < deadline:
                    if run.poll() is not None:
                        self.fail(f'Controller exited early: {run.stdout.read()}')
                    for entry in root.glob('*'):
                        spec_file, config_file = entry / 'vm' / 'spec.json', entry / 'vm' / 'boot' / 'config.json'
                        if spec_file.is_file() and config_file.is_file():
                            spec = json.loads(spec_file.read_text())
                            config = json.loads(config_file.read_text())
                            break
                    if spec is not None:
                        break
                    time.sleep(0.05)
                self.assertIsNotNone(spec, 'The guest specification was never written')
                self.assertEqual(set(spec), {'kernel', 'initrd', 'cmdline', 'cpus', 'memory_mib', 'shares', 'ports',
                                      'fuse'})
                self.assertEqual([entry['port'] for entry in spec['fuse']], [5000])
                self.assertEqual(spec['memory_mib'], policy['memory_mib'])
                self.assertEqual(spec['cpus'], max(1, min(os.cpu_count() or 1, -(-policy['cpu_percent'] // 100))))
                self.assertEqual(config['tasks'], policy['tasks'])
                self.assertEqual(config['mode'], 'job')
                self.assertEqual(config['uid'], os.getuid())
            finally:
                for session in self.cli('list'):
                    if session['state'] in ('starting', 'running'):
                        self.cli('stop', session['id'])
            self.assertEqual(json.loads(run.communicate(timeout=60)[0])['state'], 'stopped')

    @unittest.skipUnless(DARWIN, 'Elsewhere the limit is read from the kernel object that enforces it')
    def test_cpu_limit_below_one_processor_covers_every_process_of_the_guest(self):
        # A virtual machine has whole processors only; half of one has to be enforced inside the guest.
        self.policy({'cpu_percent': 50})
        busy = ('import os, resource, time\n'
                'start = time.monotonic()\n'
                'for _ in range(2):\n'
                '    if not os.fork():\n'
                '        while time.monotonic() - start < 4: pass\n'
                '        os._exit(0)\n'
                'for _ in range(2): os.wait()\n'
                'used = resource.getrusage(resource.RUSAGE_CHILDREN)\n'
                'share = (used.ru_utime + used.ru_stime) / (time.monotonic() - start)\n'
                'assert 0.1 < share < 0.65, share\n')
        run = subprocess.run([BIN, 'run', self.project, '/bin/sh', '-ec', f'python3 -c "{busy}"'], env=self.env,
                             capture_output=True, text=True, timeout=150, stdin=subprocess.DEVNULL)
        # Nothing to review after a clean exit; a share outside the bounds fails the session instead.
        state = json.loads(run.stdout.rstrip().rpartition('\n')[2])['state']
        self.assertEqual((run.returncode, state), (0, 'rejected'), run.stdout + run.stderr)

    def windows_job_limits(self, policy):
        # The protected workload keeps two sleepers alive; the job is then found and read from outside.
        workload = ("import subprocess, sys; children = [subprocess.Popen([sys.executable, '-c', "
                    "'import time; time.sleep(20)']) for _ in range(2)]; [c.wait() for c in children]")
        with subprocess.Popen([BIN, 'run', self.project, support.PYTHON, '-c', workload], env=self.env,
                              stdout=subprocess.PIPE, text=True) as run:
            try:
                deadline = time.monotonic() + 15
                sleepers = []
                while time.monotonic() < deadline:
                    if run.poll() is not None:
                        self.fail(f'Controller exited early: {run.stdout.read()}')
                    # The agent's own children are Python processes under a Python parent.
                    rows = support.processes()
                    parents = {pid: parent for pid, parent, _ in rows}
                    images = {pid: image.lower() for pid, _, image in rows}
                    owned, frontier = set(), [run.pid]
                    while frontier:
                        pid = frontier.pop()
                        for child, parent in parents.items():
                            if parent == pid and child not in owned:
                                owned.add(child)
                                frontier.append(child)
                    sleepers = [pid for pid in owned
                                if images.get(pid) == 'python.exe' and images.get(parents.get(pid, 0)) == 'python.exe']
                    if len(sleepers) == 2:
                        break
                    time.sleep(0.025)
                else:
                    self.fail('Protected children did not start')
                job = protected_job(run.pid, sleepers)
                self.assertIsNotNone(job, 'No job holds the protected children')
                self.addCleanup(KERNEL.CloseHandle, job)
                self.assertFalse(in_job(run.pid, job))
                limits = job_information(job, 9, ExtendedLimits)  # JobObjectExtendedLimitInformation
                basic = limits.BasicLimitInformation
                required = 0x2000 | 0x200 | 0x8  # KILL_ON_JOB_CLOSE | JOB_MEMORY | ACTIVE_PROCESS
                self.assertEqual(basic.LimitFlags & required, required)
                # Job memory is commit charge, paging file included: there is no separate swap allowance.
                self.assertEqual(limits.JobMemoryLimit, policy['memory_mib'] * 1024**2)
                self.assertEqual(basic.ActiveProcessLimit, policy['tasks'])
                cpu = job_information(job, 15, CpuRate)  # JobObjectCpuRateControlInformation
                # Policy percentages mean CPUQuota: 100% is one logical CPU of all processor groups.
                share = policy['cpu_percent'] * 100 // KERNEL.GetActiveProcessorCount(0xFFFF)
                self.assertEqual((cpu.ControlFlags, cpu.CpuRate), (0x1 | 0x4, min(max(share, 1), 10000)))
                # No desktop, display, shutdown, global atom, foreign handle, clipboard or system parameter access.
                self.assertEqual(job_information(job, 4, wintypes.DWORD).value, 0xFF)
            finally:
                for session in self.cli('list'):
                    if session['state'] in ('starting', 'running'):
                        self.cli('stop', session['id'])
            self.assertEqual(json.loads(run.communicate(timeout=5)[0])['state'], 'stopped')

    def test_missing_manager_or_unverifiable_limits_block_launch(self):
        if WINDOWS:
            # A controller already inside a job cannot place the session in its UI-restricted job, so the limits
            # cannot be applied. This stands in for a missing or unverifiable cgroup manager.
            result = self.cli('run', self.project, support.PYTHON, '-c', 'pass', prefix=support.wrapped('job'))
            self.assertEqual(result['state'], 'failed', result)
            self.assertIn('Contain protected process tree', result['message'])
            self.assertFalse(any(e['session'] == result['id'] and e['outcome'] == 'protected'
                                 for e in self.cli('events')))
            return
        if DARWIN:
            # Without the guest runner the VM cannot be prepared: the launch fails before anything runs.
            isolated = self.absent_runner()
            result = self.cli_binary(isolated, 'run', self.project, '/usr/bin/true')
            self.assertEqual(result['state'], 'failed', result)
            self.assertIn('Disposable VM unavailable:', result['message'])
            self.assertFalse(any(e['session'] == result['id'] and e['outcome'] == 'protected'
                                 for e in self.cli('events')))
            return
        for path in (f'/run/user/{os.getuid()}', '/sys/fs/cgroup'):
            with self.subTest(masked=path):
                result = self.cli('run', self.project, '/usr/bin/true', setup=lambda: mask_dependency(path))
                self.assertEqual(result['state'], 'failed', result)
                self.assertIn('cgroup', result['message'])
                self.assertFalse(any(e['session'] == result['id'] and e['outcome'] == 'protected'
                                     for e in self.cli('events')))

    def test_unavailable_vm_names_the_reason_and_the_fix(self):
        if WINDOWS:
            # Disposable VMs need Linux with KVM; Windows has no fix to offer.
            reason = 'Disposable VM unavailable: disposable VMs require Linux with KVM'
            self.policy({'backend': 'vm'})
            refused = self.cli('create', self.project, '-', support.PYTHON, '-c', 'pass', ok=False)
            self.assertEqual(refused, {'error': reason})
            self.assertEqual(self.cli('list'), [])
            self.policy({})
            session = self.cli('create', self.project, '-', support.PYTHON, '-c', 'pass')
            self.policy({'backend': 'vm'})
            paused = self.cli('attach', session['id'])
            self.assertEqual((paused['state'], paused['message'], 'fix' in paused), ('paused', reason, False))
            self.assertFalse(any(e['session'] == session['id'] and e['outcome'] == 'protected'
                                 for e in self.cli('events')))
            return
        if DARWIN:
            # The macOS prerequisite is the Virtualization.framework guest runner beside the endpoint.
            isolated = self.absent_runner()
            fix = 'Rebuild AgentProof: xmake build agentproof'
            self.policy({'backend': 'vm'})
            refused = self.cli_binary(isolated, 'create', self.project, '-', '/usr/bin/true', ok=False)
            self.assertTrue(refused['error'].startswith('Disposable VM unavailable: '), refused)
            self.assertIn('guest runner', refused['error'])
            self.assertEqual(refused['fix'], fix)
            self.assertEqual(self.cli('list'), [])
            # A session created before the policy moved to the VM tier stops at launch with the same answer.
            self.policy({})
            session = self.cli('create', self.project, '-', '/usr/bin/true')
            self.policy({'backend': 'vm'})
            paused = self.cli_binary(isolated, 'attach', session['id'])
            self.assertEqual((paused['state'], paused['fix']), ('paused', fix))
            self.assertIn('guest runner', paused['message'])
            self.assertFalse(any(e['session'] == session['id'] and e['outcome'] == 'protected'
                                 for e in self.cli('events')))
            return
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
        if WINDOWS:
            # The Windows prerequisite is an AppContainer grant on NUL. Only this controller sees a NUL without it.
            stand_in = self.tmp / 'nul-stand-in'
            stand_in.touch()
            masked = support.wrapped('nul', stand_in)
            refused = self.cli('create', self.project, '-', support.PYTHON, '-c', 'pass', prefix=masked, ok=False)
            self.assertEqual(refused, {'error': 'Sandbox unavailable: AppContainer sandboxes may not open the NUL device',
                                       'fix': f'"{BIN.parent / "agentproof-prepare.exe"}" install'})
            self.assertEqual(self.cli('list'), [])
            failed = self.cli('run', self.project, support.PYTHON, '-c', 'pass', prefix=masked)
            self.assertEqual(failed['state'], 'failed')
            self.assertIn('NUL device', failed['message'])
            return
        if DARWIN:
            # Without the guest runner the macOS prerequisite is explained before the project is copied.
            isolated = self.absent_runner()
            refused = self.cli_binary(isolated, 'create', self.project, '-', '/usr/bin/true', ok=False)
            self.assertTrue(refused['error'].startswith('Disposable VM unavailable: '), refused)
            self.assertEqual(self.cli('list'), [])
            failed = self.cli_binary(isolated, 'run', self.project, '/usr/bin/true')
            self.assertEqual(failed['state'], 'failed')
            self.assertIn('Disposable VM unavailable:', failed['message'])
            return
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
