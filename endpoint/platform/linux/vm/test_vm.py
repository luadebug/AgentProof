"""Boot the deployed VM helper with disposable shares and a local inference fixture."""
import gzip
import importlib.util
import json
import lzma
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import unittest


class DisposableVM(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.session = Path(tmp.name)
        for name in ('mnt', 'home-mnt'):
            (self.session / name).mkdir(mode=0o700)
        (self.session / 'passwd').write_text(
            f'agent:x:{os.getuid()}:{os.getgid()}:agent:/home/agent:/usr/bin/bash\n')
        (self.session / 'private').write_text('not in guest')
        self.tools = {'path': [], 'mounts': []}

    def start(self, command, *, resume=False, inference=False, executable='/usr/bin/bash'):
        (self.session / 'launch.json').write_text(json.dumps({
            'command': ['-ec', command], 'inference': inference, 'model': 'fixture'}))
        # Match supervisor.cpp: a clean environment and the guard's socket on descriptor 3.
        controller, writer = socket.socketpair()
        self.addCleanup(controller.close)
        reader = controller.fileno()
        writer = writer.detach()
        try:
            self.vm = subprocess.Popen([
                '/usr/bin/python3', '-I', '-c',
                'import os,sys; os.dup2(int(sys.argv[1]),3); os.execv(sys.executable,sys.argv[2:])',
                str(writer), '/usr/bin/python3', '-I', RUN, self.session, executable,
                str(int(resume)), '64', '1280', '100', '256', BWRAP, ZSTD, 'xterm-256color',
                json.dumps(self.tools)],
                env={'PATH': '/usr/bin:/bin', 'TEST_HOST_SECRET': 'hidden'}, pass_fds=(writer,),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.addCleanup(self.stop)
        finally:
            os.close(writer)
        self.assertTrue(select.select([reader], [], [], 25)[0], 'guard handshake timeout')
        marker = os.read(reader, 2)
        if marker == b'R':
            controller.sendall(b'G')  # The supervisor's go-ahead after it verified the limits.
        return marker

    def stop(self):
        if self.vm.poll() is None:
            self.vm.kill()
        self.vm.communicate(timeout=5)

    def finish(self, marker, status=0):
        output = self.vm.communicate(timeout=15)[0].decode(errors='replace')
        self.assertEqual(self.vm.returncode, status, output)
        self.assertEqual(marker, b'R' if status != 125 else b'', output)
        return output

    def test_guest_boundaries_and_resume(self):
        tools = self.session / 'tools'
        (tools / 'bin').mkdir(parents=True)
        (tools / 'bin/hello').write_text('#!/bin/sh\necho tool-ran\n')
        (tools / 'bin/hello').chmod(0o755)
        self.tools = {'path': [str(tools / 'bin')], 'mounts': [str(tools)]}
        marker = self.start(f'''
            test "$(hostname)" = agentproof-vm
            test "$(id -u)" = {os.getuid()} && test "$(id -u)" != 0
            test "$(pwd)" = /work && test "$HOME" = /home/agent
            test -z "$TEST_HOST_SECRET$AGENTPROOF_RESUME"
            test ! -e '{self.session}/private'
            test ! -e /dev/kvm && test ! -e /run/inference.sock
            test "$(ls /sys/class/net)" = lo
            test "$(ulimit -u)" = 64
            grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status
            grep -q '^Seccomp:[[:space:]]*2' /proc/self/status
            grep -q '^SigIgn:[[:space:]]*0*$' /proc/self/status
            test ! -w / && test "$(stat -c %a /)" = 755
            grep -q ' /usr virtiofs ro,' /proc/mounts
            grep -q ' /work virtiofs rw,' /proc/mounts
            test "$(stat -c %u:%g /usr/bin/bash)" = 0:0
            test "$(stat -c %u /work)" = {os.getuid()}
            test "$(hello)" = tool-ran && test "$(command -v hello)" = '{tools}/bin/hello'
            if touch '{tools}/bin/written' 2>/dev/null; then exit 9; fi
            test -t 0 && test -t 1
            python3 -I -c "import mmap, os
fd = os.open('mapped', os.O_RDWR | os.O_CREAT, 0o600); os.ftruncate(fd, 4096)
view = mmap.mmap(fd, 4096); view[:6] = b'shared'; view.flush()"
            printf 'proposal' > edited
            printf 'conversation' > "$HOME/history"
            python3 -I -c "import sqlite3; c = sqlite3.connect('$HOME/state.db')
assert c.execute('pragma journal_mode=wal').fetchone()[0] == 'wal'
c.execute('create table t(x)'); c.execute('insert into t values (1)'); c.commit()"
            touch /tmp/transient
            echo guest-finished
            exit 23
        ''')
        self.assertIn('guest-finished', self.finish(marker, 23))
        self.assertEqual((self.session / 'mnt/edited').read_text(), 'proposal')
        self.assertEqual((self.session / 'mnt/mapped').read_bytes()[:6], b'shared')
        self.assertFalse((tools / 'bin/written').exists())
        self.assertEqual((self.session / 'home-mnt/history').read_text(), 'conversation')
        self.assertEqual((self.session / 'private').read_text(), 'not in guest')
        self.finish(self.start('''
            test "$AGENTPROOF_RESUME" = 1
            test ! -e /tmp/transient
            test "$(cat edited)" = proposal
            test "$(cat "$HOME/history")" = conversation
        ''', resume=True))

    def test_broker(self):
        with socket.socket(socket.AF_UNIX) as fixture:
            fixture.bind(str(self.session / 'api'))
            fixture.listen()
            fixture.settimeout(10)
            marker = self.start('''
                python3 -I - <<'PY'
import http.client
for path in ('/v1/models', '/v1/chat/completions'):
    client = http.client.HTTPConnection('127.0.0.1', 18471, timeout=8)
    client.request('GET' if path.endswith('models') else 'POST', path, b'{}')
    answer = client.getresponse()
    assert answer.status == 200 and answer.read() == b'fixture'
    client.close()
PY
            ''', inference=True)
            if not marker:
                self.finish(marker)
            for expected in (b'GET /v1/models', b'POST /v1/chat/completions'):
                with fixture.accept()[0] as peer:
                    peer.settimeout(5)
                    request = peer.makefile('rb')
                    with request:
                        self.assertEqual(request.readline(), expected + b' HTTP/1.1\r\n')
                        self.assertIn(b'Content-Length: 2\r\n', iter(request.readline, b'\r\n'))
                        for line in request:
                            if line == b'\r\n':
                                break
                        self.assertEqual(request.read(2), b'{}')
                    peer.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\nfixture')
            self.finish(marker)

    def test_missing_executable_does_not_signal_ready(self):
        marker = self.start('touch ran', executable=str(self.session / 'missing'))
        self.finish(marker, 125)
        self.assertFalse((self.session / 'mnt/ran').exists())


class KernelModules(unittest.TestCase):
    """Kernels that build virtiofs as a module: this host has it built in."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location('run', RUN)
        self.run = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.run)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'kernel/fs/fuse').mkdir(parents=True)
        (self.root / 'kernel/fs/fuse/fuse.ko.gz').write_bytes(gzip.compress(b'fuse module'))
        (self.root / 'kernel/fs/fuse/virtiofs.ko.xz').write_bytes(lzma.compress(b'virtiofs module'))
        (self.root / 'modules.dep').write_text(
            'kernel/fs/fuse/virtiofs.ko.xz: kernel/fs/fuse/fuse.ko.gz\nkernel/fs/fuse/fuse.ko.gz:\n')

    def test_dependencies_load_first_and_builtins_are_skipped(self):
        (self.root / 'modules.builtin').write_text('kernel/fs/ext4/ext4.ko\n')
        files = self.run.modules(self.root)
        self.assertEqual([path.name for path in files], ['fuse.ko.gz', 'virtiofs.ko.xz'])
        self.assertEqual([self.run.module_data(path, ZSTD) for path in files], [b'fuse module', b'virtiofs module'])
        (self.root / 'modules.builtin').write_text('kernel/fs/fuse/fuse.ko\n')
        self.assertEqual([path.name for path in self.run.modules(self.root)], ['virtiofs.ko.xz'])
        (self.root / 'modules.builtin').write_text('kernel/fs/fuse/fuse.ko\nkernel/fs/fuse/virtiofs.ko\n')
        self.assertEqual(self.run.modules(self.root), [])

    def test_a_kernel_without_virtiofs_is_unavailable(self):
        (self.root / 'modules.builtin').write_text('')
        (self.root / 'modules.dep').write_text('kernel/fs/fuse/fuse.ko.gz:\n')
        with self.assertRaises(self.run.Unavailable) as caught:
            self.run.modules(self.root)
        self.assertIn('virtiofs', caught.exception.message)


if __name__ == '__main__':
    RUN, BWRAP, ZSTD = map(os.path.abspath, sys.argv[1:4])
    del sys.argv[1:4]
    unittest.main()
