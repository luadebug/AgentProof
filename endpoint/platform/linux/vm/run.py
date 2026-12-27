"""Run one protected agent session in a disposable KVM guest.

Usage: run.py SESSION EXECUTABLE RESUMED TASKS MEMORY_MIB CPU_PERCENT WORKSPACE_MIB BWRAP ZSTD TERM TOOLS_JSON
       run.py --check

The guest boots the host kernel with an initramfs built here and has no network
device. The host /usr, the session's private copy, its home and the administrator's
tool directories reach the guest over virtiofs: one virtiofsd per share, each in a
bubblewrap sandbox that sees only that share. QEMU runs in its own bubblewrap
sandbox with its own seccomp filter. Descriptor 3 relays the guard handshake to the
supervisor. When the host cannot run the guest the session does not start: there is
no fallback to a weaker tier. `--check` prints why as JSON, with the command that
fixes the host when one exists.
"""
import fcntl
import gzip
import json
import lzma
import math
import os
from pathlib import Path
import pwd
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from guest import Channel  # noqa: E402

PORTS = ('ctl', 'api', 'tty')
QEMU = '/usr/bin/qemu-system-x86_64'
# The daemon runs in a sandbox that holds only /usr, so it must live there.
VIRTIOFSD = ('/usr/lib/virtiofsd', '/usr/libexec/virtiofsd', '/usr/bin/virtiofsd')
# os-release IDs, then the commands that install QEMU and virtiofsd there.
INSTALL = (
    ({'arch', 'manjaro', 'endeavouros'}, 'sudo pacman -S --needed qemu-base', 'sudo pacman -S --needed virtiofsd'),
    ({'debian', 'ubuntu'}, 'sudo apt install qemu-system-x86', 'sudo apt install virtiofsd'),
    ({'fedora', 'rhel', 'centos', 'rocky', 'almalinux'}, 'sudo dnf install qemu-kvm', 'sudo dnf install virtiofsd'),
    ({'suse', 'opensuse', 'opensuse-leap', 'opensuse-tumbleweed'}, 'sudo zypper install qemu-x86',
     'sudo zypper install virtiofsd'),
    ({'alpine'}, 'sudo apk add qemu-system-x86_64', 'sudo apk add virtiofsd'),
)


class Unavailable(Exception):
    def __init__(self, message, fix=''):
        super().__init__(message)
        self.message, self.fix = message, fix


def unavailable(reason):
    print(f'agentproof-vm: {reason}', file=sys.stderr)
    sys.exit(125)


def install(package):
    """The command that installs PACKAGE ('qemu' or 'virtiofsd') on this distribution, if known."""
    try:
        fields = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    except OSError:
        return ''
    ids = {name for key in ('ID', 'ID_LIKE') for name in fields.get(key, '').strip('"\'').split()}
    for names, qemu, virtiofsd in INSTALL:
        if ids & names:
            return qemu if package == 'qemu' else virtiofsd
    return ''


def kvm():
    if not os.path.exists('/dev/kvm'):
        flags = next((line.split(':', 1)[1].split() for line in Path('/proc/cpuinfo').read_text().splitlines()
                      if line.startswith('flags')), [])
        for flag, module in (('vmx', 'kvm_intel'), ('svm', 'kvm_amd')):
            if flag in flags:
                raise Unavailable(f'/dev/kvm does not exist: the {module} module is not loaded',
                                  f'sudo modprobe {module}')
        raise Unavailable('/dev/kvm does not exist and the processor reports no hardware virtualization; '
                          'enable Intel VT-x or AMD-V in the firmware settings')
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        user = pwd.getpwuid(os.getuid()).pw_name
        raise Unavailable(f'{user} may not open /dev/kvm; sign out and back in after the fix',
                          f'sudo usermod -aG kvm {user}')


def module_name(entry):
    for suffix in ('.zst', '.xz', '.gz'):
        entry = entry.removesuffix(suffix)
    return entry.removesuffix('.ko')


def modules(root, wanted=('kernel/fs/fuse/virtiofs',)):
    """The module files that give the guest WANTED, dependencies first; none when built in."""
    try:
        builtin = {module_name(entry) for entry in (root / 'modules.builtin').read_text().split()}
    except FileNotFoundError:
        builtin = set()
    try:
        lines = (root / 'modules.dep').read_text().splitlines()
    except FileNotFoundError:
        lines = []
    dependencies = {}
    for line in lines:
        module, _, needs = line.partition(':')
        dependencies[module_name(module)] = (module, needs.split())
    order, seen = [], set()

    def visit(name):
        if name in builtin or name in seen:
            return
        if name not in dependencies:
            raise Unavailable(f'the host kernel has no {Path(name).name} support')
        seen.add(name)
        module, needs = dependencies[name]
        for need in reversed(needs):
            visit(module_name(need))
        order.append(root / module)
    for name in wanted:
        visit(name)
    return order


def module_data(path, zstd):
    if path.suffix == '.zst':
        return subprocess.run([zstd, '-dcq', path], check=True, capture_output=True).stdout
    if path.suffix == '.xz':
        return lzma.decompress(path.read_bytes())
    if path.suffix == '.gz':
        return gzip.decompress(path.read_bytes())
    return path.read_bytes()


def host():
    """The kernel image, virtiofsd and guest modules, or Unavailable with what fixes this host."""
    kvm()
    if not os.access(QEMU, os.X_OK):
        raise Unavailable(f'QEMU is not installed ({QEMU} is missing)', install('qemu'))
    virtiofsd = next((path for path in VIRTIOFSD if os.access(path, os.X_OK)), None)
    if virtiofsd is None:
        raise Unavailable('virtiofsd is not installed', install('virtiofsd'))
    release = os.uname().release
    images = (Path('/usr/lib/modules') / release / 'vmlinuz', Path('/boot') / f'vmlinuz-{release}')
    kernel = next((image for image in images if image.is_file()), None)
    if kernel is None:
        raise Unavailable(f'no kernel image for {release} in /usr/lib/modules or /boot')
    if not os.access(kernel, os.R_OK):
        raise Unavailable(f'{kernel} is readable only by root', f'sudo chmod 0644 {shlex.quote(str(kernel))}')
    return kernel, virtiofsd, modules(Path('/usr/lib/modules') / release)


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


def initramfs(files, zstd):
    entries = [(name, stat.S_IFDIR | 0o755, b'') for name in (
        'dev', 'proc', 'sys', 'usr', 'boot', 'work', 'home', 'home/agent', 'tmp', 'run', 'etc', 'modules')]
    links = {'bin': 'usr/bin', 'sbin': 'usr/bin', 'lib': 'usr/lib', 'lib64': 'usr/lib', 'etc/passwd': '/boot/passwd'}
    links.update({name: f'/boot/{name}' for name in (
        'guard', 'agent', 'launch.py', 'bridge.py', 'system.md', 'launch.json')})
    entries += [(name, stat.S_IFLNK | 0o777, target.encode()) for name, target in links.items()]
    entries.append(('init', stat.S_IFREG | 0o755, (HERE / 'init').read_bytes()))
    for index, path in enumerate(files):
        entries.append((f'modules/{index}.ko', stat.S_IFREG | 0o644, module_data(path, zstd)))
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
    if sys.argv[1:] == ['--check']:
        try:
            host()
        except Unavailable as error:
            print(json.dumps({'message': error.message, 'fix': error.fix}))
            sys.exit(125)
        return
    session, executable, resumed, tasks, memory, cpu, _workspace, bwrap, zstd, term, tools = sys.argv[1:12]
    session, tasks, memory, cpu, tools = Path(session), int(tasks), int(memory), int(cpu), json.loads(tools)
    try:
        kernel, virtiofsd, files = host()
    except Unavailable as error:
        unavailable(error.message)
    if not (os.path.isfile(executable) and os.access(executable, os.X_OK)):
        unavailable('executable unavailable')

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
            'inference': bool(launch.get('inference')), 'rows': rows, 'cols': cols, 'term': term,
            'tools': tools['mounts'], 'path': ':'.join([*tools['path'], '/usr/bin', '/bin'])}))
        (vm / 'initrd').write_bytes(initramfs(files, zstd))
        listeners = {}
        # A socket path holds at most 107 bytes; a long home or state directory would exceed it.
        directory = os.open(sockets, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for name in PORTS:
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
                listener.bind(f'/proc/self/fd/{directory}/{name}')
                listener.listen(1)
                listeners[name] = listener
        finally:
            os.close(directory)
        # (tag, host directory, read-only)
        shares = [('usr', '/usr', True), ('boot', boot, True), ('work', session / 'mnt', False),
                  ('home', session / 'home-mnt', False)]
        shares += [(f'tool{index}', path, True) for index, path in enumerate(tools['mounts'])]
        daemons = []
        try:
            for tag, source, readonly in shares:
                daemons.append(serve(bwrap, virtiofsd, sockets, tag, source, readonly,
                                     executable if tag == 'boot' else None))
            for (tag, *_), daemon in zip(shares, daemons):
                if not ready(daemon, sockets / f'fs-{tag}'):
                    print(f'agentproof-vm: the {tag} share did not start', file=sys.stderr)
                    sys.exit(125)
            sys.exit(boot_machine(session, vm, kernel, listeners, [tag for tag, *_ in shares], tasks, memory, cpu,
                                  bwrap))
        finally:
            for daemon in daemons:
                daemon.kill()
                daemon.wait()
    finally:
        shutil.rmtree(vm, ignore_errors=True)


def sandbox(bwrap):
    """A bubblewrap prefix with the host /usr and nothing else from the host file system."""
    return [bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
            '--setenv', 'PATH', '/usr/bin', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib64',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev']


def serve(bwrap, virtiofsd, sockets, tag, source, readonly, executable):
    """One virtiofsd that sees only SOURCE. Read-only shares come from the host's root, which the
    user namespace shows as the overflow user; the guest sees it as root again."""
    command = [*sandbox(bwrap), '--bind', sockets, '/sockets', '--ro-bind' if readonly else '--bind', source, '/share']
    if executable:
        command += ['--ro-bind', executable, '/share/agent']
    command += ['--', virtiofsd, '--shared-dir', '/share', '--socket-path', f'/sockets/fs-{tag}', '--sandbox', 'none',
                '--inode-file-handles=never', '--log-level', 'error']
    if readonly:
        command += ['--readonly', '--cache', 'always', '--translate-uid', 'host:65534:0:1',
                    '--translate-gid', 'host:65534:0:1']
    else:
        # No write-back cache: a quota or I/O error reaches the writer.
        command += ['--cache', 'auto']
    return subprocess.Popen(command, close_fds=True, stdin=subprocess.DEVNULL)


def ready(daemon, path, timeout=10):
    deadline = time.monotonic() + timeout
    while not path.is_socket():
        if daemon.poll() is not None or time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


def boot_machine(session, vm, kernel, listeners, tags, tasks, memory, cpu, bwrap):
    guest_memory = memory - min(1024, memory // 4)
    processors = max(1, min(os.cpu_count() or 1, math.ceil(cpu / 100)))
    # vhost-user devices need guest memory the share daemons can map.
    qemu = [QEMU, '-nodefaults', '-no-user-config', '-display', 'none', '-no-reboot',
            '-object', f'memory-backend-memfd,id=memory,size={guest_memory}M,share=on',
            '-machine', 'q35,accel=kvm,smm=off,vmport=off,memory-backend=memory', '-cpu', 'host',
            '-smp', str(processors), '-m', f'{guest_memory}M', '-kernel', str(kernel), '-initrd', '/vm/initrd',
            '-append', 'quiet loglevel=0 panic=-1 rdinit=/init',
            '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
            '-chardev', 'stdio,id=console,signal=off', '-device', 'virtio-serial-pci',
            '-device', 'virtconsole,chardev=console', '-nic', 'none']
    for name in PORTS:
        qemu += ['-chardev', f'socket,id={name},path=/sockets/{name}',
                 '-device', f'virtserialport,chardev={name},name=agentproof.{name}']
    for tag in tags:
        qemu += ['-chardev', f'socket,id=fs-{tag},path=/sockets/fs-{tag}',
                 '-device', f'vhost-user-fs-pci,chardev=fs-{tag},tag={tag}']
    command = [*sandbox(bwrap), '--dev-bind', '/dev/kvm', '/dev/kvm', '--tmpfs', '/tmp',
               '--ro-bind', vm / 'initrd', '/vm/initrd', '--bind', vm / 'sockets', '/sockets', '--', *qemu]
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
                # A resize during the boot may have reached nobody: tell the guest the current size.
                os.kill(os.getpid(), signal.SIGWINCH)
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
