"""Run one protected session in a disposable Linux guest on Apple's Virtualization framework.

Usage: run.py --check
       run.py SESSION EXECUTABLE RESUMED TASKS MEMORY_MIB CPU_PERCENT WORKSPACE_MIB BWRAP ZSTD TERM TOOLS_JSON
       run.py --job SESSION TASKS MEMORY_MIB CPU_PERCENT WORKSPACE_MIB TERM TOOLS_JSON -- ARGV...

The guest is a self-contained Alpine rootfs (kernel, modules, init and the Linux guard) that boots
from the image built beside the binaries. The session's private copy, its home, the boot files and
the administrator's tool directories reach the guest over virtiofs. The machine has no network
device. Besides the console, the control ports are extra virtio console devices, so the guest sees
them as /dev/hvc1, /dev/hvc2, /dev/hvc3 in the order 'ports' in the boot config lists them. An
interactive session relays the guard handshake on descriptor 3; a job uses its standard output as
the handshake, exactly like the guard's job mode expects. When the host cannot run the guest the
session does not start: there is no fallback to a weaker tier. `--check` prints why as JSON, with
the command that fixes the host when one exists.
"""
import fcntl
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from guest import Channel  # noqa: E402

PORTS = ('ctl', 'api', 'tty')
VZ = 'agentproof-vz'
KERNEL = 'vmlinuz'
INITRD = 'initrd'
GUARD = 'guard'
BUILD_FIX = 'Rebuild AgentProof: xmake build agentproof-vm-image'


class Unavailable(Exception):
    def __init__(self, message, fix=''):
        super().__init__(message)
        self.message, self.fix = message, fix


def unavailable(reason):
    print(f'agentproof-vm: {reason}', file=sys.stderr)
    sys.exit(125)


def check():
    """--check: the guest image and the helper's own refusals (hardware, entitlement, kernel)."""
    kernel, initrd = HERE / KERNEL, HERE / INITRD
    if not kernel.is_file():
        raise Unavailable(f'the guest kernel {kernel} is missing', BUILD_FIX)
    if not initrd.is_file():
        raise Unavailable(f'the guest initramfs {initrd} is missing', BUILD_FIX)
    helper = HERE.parent / VZ
    if not helper.is_file():
        raise Unavailable(f'the virtualization helper {helper} is missing',
                          'Rebuild AgentProof: xmake build agentproof-vz')
    result = subprocess.run([str(helper), '--check', str(kernel)], capture_output=True, text=True)
    if result.returncode == 0:
        return
    answer = json.loads(result.stdout) if result.stdout.strip() else None
    if result.returncode == 125 and isinstance(answer, dict) and 'message' in answer:
        raise Unavailable(answer['message'], answer.get('fix', ''))
    raise Unavailable('the virtualization helper failed: ' + (result.stderr.strip() or result.stdout.strip()), '')


def window():
    try:
        rows, cols = struct.unpack('HHHH', fcntl.ioctl(0, termios.TIOCGWINSZ, b'\0' * 8))[:2]
        if rows and cols:
            return rows, cols
    except OSError:
        pass
    return 24, 80


def guest_executable(host, boot):
    """The guest's copy of the executable: a Linux binary is copied in; a macOS binary means the
    path names a program inside the guest rootfs (sh, bash, python3, ...), so link to that path."""
    target = boot / 'agent'
    if target.exists() or target.is_symlink():
        target.unlink()
    data = Path(host).read_bytes()[:4] if os.path.isfile(host) else b''
    if data == b'\x7fELF':
        shutil.copyfile(host, target)
        os.chmod(target, 0o755)
    else:
        target.symlink_to(host)


def boot(session, *, executable=None, agent=False, resumed=False, tasks=0, memory_mib=0, cpu_percent=100,
         term='xterm-256color', tools=None, job=None):
    vm = session / 'vm'
    shutil.rmtree(vm, ignore_errors=True)
    vm.mkdir(mode=0o700)
    boot_dir = vm / 'boot'
    boot_dir.mkdir()
    bin_dir = HERE.parent
    shutil.copy(HERE / 'guest.py', boot_dir / 'guest.py')
    shutil.copy(HERE / GUARD, boot_dir / 'guard')
    os.chmod(boot_dir / 'guard', 0o755)
    path = ':'.join([*tools['path'], '/usr/bin', '/bin'])
    if agent:
        launch = json.loads((session / 'launch.json').read_text())
        for source in (bin_dir / 'launch.py', bin_dir / 'bridge.py', bin_dir / 'system.md',
                       session / 'launch.json', session / 'passwd'):
            shutil.copy(source, boot_dir / source.name)
        guest_executable(executable, boot_dir)
        rows, cols = window()
        config = {'uid': os.getuid(), 'gid': os.getgid(), 'tasks': tasks, 'resume': resumed == '1',
                  'inference': bool(launch.get('inference')), 'rows': rows, 'cols': cols, 'term': term,
                  'tools': tools['mounts'], 'path': path, 'ports': list(PORTS)}
        work, home = session / 'mnt', session / 'home-mnt'
        port_names = PORTS
        original = None
    else:
        argv, demo, folder = job
        if demo:
            config = {'demo': demo, 'folder': folder}
        else:
            guest_executable(argv[0], boot_dir)
            config = {'command': list(argv[1:])}
        config.update({'mode': 'job', 'uid': os.getuid(), 'gid': os.getgid(), 'tasks': tasks,
                       'tools': tools['mounts'], 'path': path, 'ports': ['ctl']})
        work, home = session / 'job-work', session / 'job-home'
        port_names = ('ctl',)
        original = folder if demo else None
    (boot_dir / 'config.json').write_text(json.dumps(config))
    shares = [{'tag': 'boot', 'path': str(boot_dir), 'readonly': True},
              {'tag': 'work', 'path': str(work), 'readonly': False},
              {'tag': 'home', 'path': str(home), 'readonly': False}]
    shares += [{'tag': f'tool{index}', 'path': str(path), 'readonly': True}
               for index, path in enumerate(tools['mounts'])]
    if original:
        shares.append({'tag': 'original', 'path': str(original), 'readonly': True})
    socks = {}
    for name in port_names:
        socks[name] = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    child_fds = [socks[name][1].fileno() for name in port_names]
    processors = max(1, min(os.cpu_count() or 1, math.ceil(cpu_percent / 100)))
    spec = {'kernel': str(HERE / KERNEL), 'initrd': str(HERE / INITRD),
            'cmdline': 'quiet loglevel=0 panic=-1 rdinit=/init',
            'cpus': processors, 'memory_mib': memory_mib, 'shares': shares, 'ports': child_fds}
    (vm / 'spec.json').write_text(json.dumps(spec))
    stdio = None
    if not agent:
        stdio = open(os.devnull, 'r+b')
    machine = subprocess.Popen([str(bin_dir / VZ), str(vm / 'spec.json')],
                               stdin=stdio if stdio else None, stdout=stdio if stdio else None,
                               stderr=stdio if stdio else None,
                               pass_fds=child_fds, close_fds=True)
    for _, theirs in socks.values():
        theirs.close()
    state = {'ready': False, 'status': None}
    handshake = 3 if agent else 1

    def control():
        ctl = socks['ctl'][0]
        while True:
            try:
                byte = ctl.recv(1)
            except OSError:
                return
            if not byte:
                return
            if byte == b'R' and not state['ready']:
                state['ready'] = True
                os.write(handshake, b'R')
                # The supervisor answers only after it confirmed the resource limits.
                if os.read(handshake, 1) != b'G':
                    machine.kill()
                    return
                ctl.sendall(b'G')
            elif byte == b'X':
                status = ctl.recv(1)
                state['status'] = status[0] if status else 1
                ctl.sendall(b'A')
    threading.Thread(target=control, daemon=True).start()
    if agent:
        def connect():
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            try:
                upstream.connect(str(session / 'api'))
                return upstream
            except OSError:
                upstream.close()
                return None
        api = socks['api'][0]
        channel = Channel(api.recv, api.sendall, connect)
        threading.Thread(target=channel.serve, daemon=True).start()

        def resize(*_):
            rows, cols = window()
            try:
                socks['tty'][0].sendall(struct.pack('>HH', rows, cols))
            except OSError:
                pass
        signal.signal(signal.SIGWINCH, resize)
    machine.wait()
    if stdio is not None:
        stdio.close()
    shutil.rmtree(vm, ignore_errors=True)
    return state, machine


def main():
    if sys.argv[1:] == ['--check']:
        try:
            check()
        except Unavailable as error:
            print(json.dumps({'message': error.message, 'fix': error.fix}))
            sys.exit(125)
        return
    if len(sys.argv) >= 2 and sys.argv[1] == '--job':
        args = sys.argv[2:]
        split = args.index('--')
        session = Path(args[0])
        tasks, memory, cpu, term = int(args[1]), int(args[2]), int(args[3]), args[5]
        tools = json.loads(args[6])
        argv = args[split + 1:]
        try:
            check()
        except Unavailable as error:
            unavailable(error.message)
        work = session / 'job-work'
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(session / 'lower', work, symlinks=True)
        demo = bool(argv) and argv[0] == '--demo'
        job = (argv, argv[1], argv[2]) if demo else (argv, None, None)
        state, machine = boot(session, agent=False, tasks=tasks, memory_mib=memory, cpu_percent=cpu, term=term,
                              tools=tools, job=job)
        if state['status'] is not None:
            sys.exit(state['status'])
        print(f'agentproof-vm: the machine stopped without an exit status ({machine.returncode})', file=sys.stderr)
        sys.exit(1 if state['ready'] else 125)
    session, executable, resumed, tasks, memory, cpu, _workspace, _bwrap, _zstd, term, tools = sys.argv[1:12]
    session, tasks, memory, cpu, tools = Path(session), int(tasks), int(memory), int(cpu), json.loads(tools)
    try:
        check()
    except Unavailable as error:
        unavailable(error.message)
    if not os.path.isfile(executable):
        unavailable('executable unavailable')
    state, machine = boot(session, executable=executable, agent=True, resumed=resumed, tasks=tasks,
                          memory_mib=memory, cpu_percent=cpu, term=term, tools=tools)
    if state['status'] is not None:
        sys.exit(state['status'])
    print(f'agentproof-vm: the machine stopped without an exit status ({machine.returncode})', file=sys.stderr)
    sys.exit(1 if state['ready'] else 125)


if __name__ == '__main__':
    main()
