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
import ctypes
import fcntl
import json
import math
import select
import os
from pathlib import Path
import shlex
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
JOB_PORTS = ('ctl',)
FUSE_PORTS = {'work': 5000, 'home': 5001}
# The supervisor serves each workspace over a FUSE session listening on a short /tmp socket.
FUSE_SOCKETS = {'work': 'mnt', 'home': 'home-mnt'}
KERNEL = 'vmlinuz'
INITRD = 'initrd'
GUARD = 'guard'
BUILD_FIX = 'Rebuild AgentProof: xmake build agentproof-vm-image'


def apple_silicon():
    """The processor of the Mac: under Rosetta an x86_64 Python sees 1 as well."""
    value, size = ctypes.c_int(0), ctypes.c_size_t(ctypes.sizeof(ctypes.c_int))
    return ctypes.CDLL(None).sysctlbyname(b'hw.optional.arm64', ctypes.byref(value), ctypes.byref(size),
                                          None, ctypes.c_size_t(0)) == 0 and value.value == 1


# Virtualization.framework runs only guests of the Mac's own processor, and only from a native helper.
ARM = apple_silicon()
IMAGE = HERE / 'arm64' if ARM else HERE
VZ = 'agentproof-vz-arm64' if ARM else 'agentproof-vz'


class Unavailable(Exception):
    def __init__(self, message, fix=''):
        super().__init__(message)
        self.message, self.fix = message, fix


def unavailable(reason):
    print(f'agentproof-vm: {reason}', file=sys.stderr)
    sys.exit(125)


def check():
    """--check: the guest image and the helper's own refusals (hardware, entitlement, kernel)."""
    kernel, initrd = IMAGE / KERNEL, IMAGE / INITRD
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
    path names a program inside the guest rootfs (sh, bash, python3, ...), so a wrapper runs it by
    that name. A wrapper instead of a symlink: /agent as argv[0] would hide the applet name from
    busybox multicall binaries such as /bin/sh."""
    target = boot / 'agent'
    if target.exists() or target.is_symlink():
        target.unlink()
    data = Path(host).read_bytes()[:4] if os.path.isfile(host) else b''
    if data == b'\x7fELF':
        # APFS clones the file, which takes no time and no space. Another volume gets a real copy.
        if ctypes.CDLL(None).clonefile(os.fsencode(host), os.fsencode(target), 0):
            shutil.copyfile(host, target)
    else:
        target.write_text('#!/bin/sh\nexec ' + shlex.quote(host) + ' "$@"\n')
    os.chmod(target, 0o755)


def boot(session, *, executable=None, agent=False, resumed=False, tasks=0, memory_mib=0, cpu_percent=100,
         term='xterm-256color', tools=None, job=None):
    vm = session / 'vm'
    shutil.rmtree(vm, ignore_errors=True)
    vm.mkdir(mode=0o700)
    boot_dir = vm / 'boot'
    boot_dir.mkdir()
    bin_dir = HERE.parent
    shutil.copy(HERE / 'guest.py', boot_dir / 'guest.py')
    shutil.copy(IMAGE / GUARD, boot_dir / 'guard')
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
                  'tools': tools['mounts'], 'path': path, 'ports': list(PORTS),
                  'fuse': dict(FUSE_PORTS), 'console_tty': os.isatty(0) and os.isatty(1)}
        port_names = PORTS
        fuse_names = ('work', 'home')
        original = None
    else:
        argv, demo, folder, original = job
        if demo:
            config = {'demo': demo, 'folder': folder}
        else:
            guest_executable(argv[0], boot_dir)
            config = {'command': list(argv[1:])}
        config.update({'mode': 'job', 'uid': os.getuid(), 'gid': os.getgid(), 'tasks': tasks,
                       'tools': tools['mounts'], 'path': path, 'ports': list(JOB_PORTS),
                       'fuse': {'work': FUSE_PORTS['work']}})
        port_names = JOB_PORTS
        fuse_names = ('work',)
    config['cpu_percent'] = cpu_percent
    (boot_dir / 'config.json').write_text(json.dumps(config))
    shares = [{'tag': 'boot', 'path': str(boot_dir), 'readonly': True}]
    shares += [{'tag': f'tool{index}', 'path': str(path), 'readonly': True}
               for index, path in enumerate(tools['mounts'])]
    if original:
        shares.append({'tag': 'original', 'path': str(original), 'readonly': True})
    socks = {name: socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM) for name in port_names}
    child_fds = [socks[name][1].fileno() for name in port_names]
    processors = max(1, min(os.cpu_count() or 1, math.ceil(cpu_percent / 100)))
    fuse = [{'port': FUSE_PORTS[name], 'socket': f'/tmp/agentproof-{session.name}-{FUSE_SOCKETS[name]}.sock'}
            for name in fuse_names]
    # clearcpuid=250 hides IBPB on Intel: with it the guest kernel faults in its own code patching (__text_poke) and
    # panics when the first FUSE mount switches a static call.
    spec = {'kernel': str(IMAGE / KERNEL), 'initrd': str(IMAGE / INITRD),
            'cmdline': 'quiet loglevel=0 panic=-1 rdinit=/init agentproof-fuse=1' + ('' if ARM else ' clearcpuid=250'),
            'cpus': processors, 'memory_mib': memory_mib, 'shares': shares, 'ports': child_fds, 'fuse': fuse}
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
                # A resize during the boot may have reached nobody: tell the guest the current size.
                if agent:
                    os.kill(os.getpid(), signal.SIGWINCH)
                ctl.sendall(b'G')
            elif byte == b'X':
                status = ctl.recv(1)
                state['status'] = status[0] if status else 1
                ctl.sendall(b'A')
    threading.Thread(target=control, daemon=True).start()
    if agent:
        # AF_UNIX paths are short; the session directory can be deep, so reach the broker socket
        # through a short link in /tmp (connect resolves symlinks).
        broker_socket = session / 'api'
        if sys.platform == 'darwin' and len(str(broker_socket).encode()) >= 104:
            link = Path(f'/tmp/agentproof-{session.name}-api')
            try:
                link.unlink()
            except FileNotFoundError:
                pass
            link.symlink_to(broker_socket)
            broker_socket = link
        def connect():
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                upstream.connect(str(broker_socket))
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
        original = args[1] or None
        tasks, memory, cpu, term = int(args[2]), int(args[3]), int(args[4]), args[6]
        tools = json.loads(args[7])
        argv = args[split + 1:]
        try:
            check()
        except Unavailable as error:
            unavailable(error.message)
        demo = bool(argv) and argv[0] == '--demo'
        job = (argv, argv[1], argv[2], original) if demo else (argv, None, None, None)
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
