"""Run one protected agent session in a disposable KVM guest.

Usage: run.py SESSION EXECUTABLE RESUMED TASKS MEMORY_MIB CPU_PERCENT WORKSPACE_MIB BWRAP ZSTD [TERM]

The guest boots the host kernel with an initramfs built here, mounts the host /usr
read-only and the session's private copy and home over 9p, and has no network
device. QEMU itself runs in a bubblewrap sandbox with its own seccomp filter.
Descriptor 3 relays the guard handshake to the supervisor. Without KVM the session
does not start: there is no fallback to a weaker tier.
"""
import fcntl
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from guest import Channel  # noqa: E402

MODULES = ('kernel/fs/netfs/netfs.ko.zst', 'kernel/net/9p/9pnet.ko.zst', 'kernel/net/9p/9pnet_virtio.ko.zst',
           'kernel/fs/9p/9p.ko.zst')
PORTS = ('ctl', 'api', 'tty')


def unavailable(reason):
    print(f'agentproof-vm: {reason}', file=sys.stderr)
    sys.exit(125)


def cpio(entries):
    """An uncompressed newc archive of (name, mode, data) entries."""
    out = bytearray()
    for ino, (name, mode, data) in enumerate([*entries, ('TRAILER!!!', 0, b'')], 1):
        encoded = name.encode() + b'\0'
        links = 2 if stat.S_ISDIR(mode) else 1
        fields = (ino, mode, 0, 0, links, 0, len(data), 0, 0, 0, 0, len(encoded), 0)
        out += b'070701' + ''.join(f'{v:08X}' for v in fields).encode() + encoded
        out += b'\0' * (-len(out) % 4) + data
        out += b'\0' * (-len(out) % 4)
    return bytes(out)


def initramfs(release, zstd):
    entries = [(name, stat.S_IFDIR | 0o755, b'') for name in (
        'dev', 'proc', 'sys', 'usr', 'boot', 'work', 'home', 'home/agent', 'tmp', 'run', 'etc', 'modules')]
    links = {'bin': 'usr/bin', 'sbin': 'usr/bin', 'lib': 'usr/lib', 'lib64': 'usr/lib', 'etc/passwd': '/boot/passwd'}
    links.update({name: f'/boot/{name}' for name in (
        'guard', 'agent', 'launch.py', 'bridge.py', 'system.md', 'launch.json')})
    entries += [(name, stat.S_IFLNK | 0o777, target.encode()) for name, target in links.items()]
    entries.append(('init', stat.S_IFREG | 0o755, (HERE / 'init').read_bytes()))
    for index, module in enumerate(MODULES):
        compressed = Path('/usr/lib/modules') / release / module
        data = subprocess.run([zstd, '-dcq', compressed], check=True, capture_output=True).stdout
        entries.append((f'modules/{index}.ko', stat.S_IFREG | 0o644, data))
    return cpio(entries)


def window():
    try:
        rows, cols = struct.unpack('HHHH', fcntl.ioctl(0, termios.TIOCGWINSZ, b'\0' * 8))[:2]
        if rows and cols:
            return rows, cols
    except OSError:
        pass
    return 24, 80


def main():
    session, executable, resumed, tasks, memory, cpu, _workspace, bwrap, zstd = sys.argv[1:10]
    term = sys.argv[10] if len(sys.argv) > 10 else 'xterm-256color'
    session, tasks, memory, cpu = Path(session), int(tasks), int(memory), int(cpu)
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        unavailable('KVM is not available')
    if not (os.path.isfile(executable) and os.access(executable, os.X_OK)):
        unavailable('executable unavailable')
    release = os.uname().release
    kernel = Path('/usr/lib/modules') / release / 'vmlinuz'
    if not kernel.is_file():
        unavailable(f'no kernel image for {release}')

    vm = session / 'vm'
    shutil.rmtree(vm, ignore_errors=True)
    vm.mkdir(mode=0o700)
    try:
        boot, sockets = vm / 'boot', vm / 'sockets'
        boot.mkdir()
        sockets.mkdir()
        rows, cols = window()
        launch = json.loads((session / 'launch.json').read_text())
        bin_dir = HERE.parent
        for source in (bin_dir / 'agentproof-guard', bin_dir / 'launch.py', bin_dir / 'bridge.py',
                       bin_dir / 'system.md', session / 'launch.json', session / 'passwd', HERE / 'guest.py'):
            shutil.copy(source, boot / ('guard' if source.name == 'agentproof-guard' else source.name))
        (boot / 'agent').touch()
        (boot / 'config.json').write_text(json.dumps({
            'uid': os.getuid(), 'gid': os.getgid(), 'tasks': tasks, 'resume': resumed == '1',
            'inference': bool(launch.get('inference')), 'rows': rows, 'cols': cols, 'term': term}))
        (vm / 'initrd').write_bytes(initramfs(release, zstd))
        listeners = {}
        for name in PORTS:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            listener.bind(str(sockets / name))
            listener.listen(1)
            listeners[name] = listener
        sys.exit(boot_machine(session, vm, executable, kernel, listeners, tasks, memory, cpu, bwrap))
    finally:
        shutil.rmtree(vm, ignore_errors=True)


def boot_machine(session, vm, executable, kernel, listeners, tasks, memory, cpu, bwrap):
    guest_memory = memory - min(1024, memory // 4)
    processors = max(1, min(os.cpu_count() or 1, math.ceil(cpu / 100)))
    shares = (('usr', '/usr', True), ('boot', '/share/boot', True), ('work', '/share/work', False),
              ('home', '/share/home', False))
    qemu = ['qemu-system-x86_64', '-nodefaults', '-no-user-config', '-display', 'none', '-no-reboot',
            '-machine', 'q35,accel=kvm,smm=off,vmport=off', '-cpu', 'host', '-smp', str(processors),
            '-m', f'{guest_memory}M', '-kernel', str(kernel), '-initrd', '/vm/initrd',
            '-append', 'quiet loglevel=0 panic=-1 rdinit=/init',
            '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
            '-chardev', 'stdio,id=console,signal=off', '-device', 'virtio-serial-pci',
            '-device', 'virtconsole,chardev=console', '-nic', 'none']
    for name in PORTS:
        qemu += ['-chardev', f'socket,id={name},path=/sockets/{name}',
                 '-device', f'virtserialport,chardev={name},name=agentproof.{name}']
    for tag, path, readonly in shares:
        options = f'local,id={tag},path={path},security_model=none,multidevs=remap'
        qemu += ['-fsdev', options + (',readonly=on' if readonly else ''),
                 '-device', f'virtio-9p-pci,fsdev={tag},mount_tag={tag}']
    command = [bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
               '--setenv', 'PATH', '/usr/bin', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib64',
               '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev',
               '--dev-bind', '/dev/kvm', '/dev/kvm', '--tmpfs', '/tmp',
               '--ro-bind', vm / 'initrd', '/vm/initrd', '--bind', vm / 'sockets', '/sockets',
               '--bind', session / 'mnt', '/share/work', '--bind', session / 'home-mnt', '/share/home',
               '--ro-bind', vm / 'boot', '/share/boot', '--ro-bind', executable, '/share/boot/agent',
               '--', *qemu]
    machine = subprocess.Popen(command, close_fds=True)
    ports = {}
    for name, listener in listeners.items():
        listener.settimeout(30)
        try:
            ports[name] = listener.accept()[0]
        except OSError:
            machine.kill()
            machine.wait()
            print(f'agentproof-vm: the machine did not open its {name} port', file=sys.stderr)
            return 125
        listener.close()
    for peer in ports.values():
        peer.settimeout(None)

    state = {'ready': False, 'status': None}

    def control():
        ctl = ports['ctl']
        while byte := ctl.recv(1):
            if byte == b'R' and not state['ready']:
                state['ready'] = True
                os.write(3, b'R')
                # The supervisor answers only after it confirmed the resource limits.
                if os.read(3, 1) != b'G':
                    machine.kill()
                    return
                ctl.sendall(b'G')
            elif byte == b'X':
                status = ctl.recv(1)
                state['status'] = status[0] if status else 1
                ctl.sendall(b'A')
    threading.Thread(target=control, daemon=True).start()

    def connect():
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        try:
            upstream.connect(str(session / 'api'))
            return upstream
        except OSError:
            upstream.close()
            return None
    api = ports['api']
    channel = Channel(api.recv, api.sendall, connect)
    threading.Thread(target=channel.serve, daemon=True).start()

    def resize(*_):
        rows, cols = window()
        try:
            ports['tty'].sendall(struct.pack('>HH', rows, cols))
        except OSError:
            pass
    signal.signal(signal.SIGWINCH, resize)

    machine.wait()
    if state['status'] is not None:
        return state['status']
    print(f'agentproof-vm: the machine stopped without an exit status ({machine.returncode})', file=sys.stderr)
    return 1 if state['ready'] else 125


if __name__ == '__main__':
    main()
