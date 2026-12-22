"""PID 1 of the disposable guest: start the guarded agent on the console and report its exit.

The host and the guest share three ports besides the console: ctl carries the
guard handshake and the exit status, api multiplexes inference connections, and
tty carries terminal resizes. On QEMU they are named virtio-serial ports; under
Apple's Virtualization.framework they are extra virtio console devices, the guest
sees /dev/hvc1, /dev/hvc2, ... in the order the boot config lists them.
"""
import ctypes
import fcntl
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import struct
import termios
import threading

RB_POWER_OFF = 0x4321FEDC
MS_RDONLY, MS_NOSUID, MS_NODEV = 0x1, 0x2, 0x4
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1


class Channel:
    """Many byte streams over one port. A frame is a stream id, a length and the data; length 0 ends
    the sender's direction. A stream closes once both directions have ended."""

    def __init__(self, read, write, connect=None):
        self.read, self.write, self.connect = read, write, connect
        self.lock = threading.Lock()
        self.peers, self.ended = {}, {}
        self.last = 0

    def send(self, ident, data):
        with self.lock:
            self.write(struct.pack('>II', ident, len(data)) + data)

    def attach(self, peer, ident=None):
        with self.lock:
            if ident is None:
                ident = self.last = self.last + 1
            else:
                self.last = ident
            self.peers[ident], self.ended[ident] = peer, set()
        threading.Thread(target=self.pump, args=(ident, peer), daemon=True).start()

    def finish(self, ident, direction):
        with self.lock:
            ended = self.ended.get(ident)
            if ended is None:
                return
            ended.add(direction)
            if len(ended) < 2:
                return
            peer = self.peers.pop(ident)
            del self.ended[ident]
        peer.close()

    def pump(self, ident, peer):
        try:
            while data := peer.recv(65536):
                self.send(ident, data)
        except OSError:
            pass
        self.send(ident, b'')
        self.finish(ident, 'out')

    def deliver(self, ident, data):
        with self.lock:
            peer, fresh = self.peers.get(ident), ident > self.last
        if peer is None:
            # Only the connecting side opens streams, with increasing ids; anything else is stale.
            if not fresh or not data or self.connect is None:
                return
            peer = self.connect()
            if peer is None:
                with self.lock:
                    self.last = ident
                self.send(ident, b'')
                return
            self.attach(peer, ident)
        if data:
            try:
                peer.sendall(data)
            except OSError:
                pass
            return
        try:
            peer.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        self.finish(ident, 'in')

    def serve(self):
        buffer = b''
        while chunk := self.read(65536):
            buffer += chunk
            while len(buffer) >= 8:
                ident, size = struct.unpack('>II', buffer[:8])
                if len(buffer) < 8 + size:
                    break
                data, buffer = buffer[8:8 + size], buffer[8 + size:]
                self.deliver(ident, data)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


# The extra console devices under Virtualization.framework, in config order (hvc1, hvc2, ...).
CONSOLE_PORTS = []


def port(name):
    named = Path('/sys/class/virtio-ports')
    if named.is_dir():
        for entry in named.iterdir():
            if (entry / 'name').read_text().strip() == name:
                return os.open(f'/dev/{entry.name}', os.O_RDWR | os.O_CLOEXEC)
        raise SystemExit(f'agentproof-vm: missing port {name}')
    short = name.rsplit('.', 1)[-1]
    if short not in CONSOLE_PORTS:
        raise SystemExit(f'agentproof-vm: missing port {name}')
    return os.open(f'/dev/hvc{CONSOLE_PORTS.index(short) + 1}', os.O_RDWR | os.O_CLOEXEC)


def loopback():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        flags = struct.unpack('16sH14x', fcntl.ioctl(probe, SIOCGIFFLAGS, struct.pack('16sH14x', b'lo', 0)))[1]
        fcntl.ioctl(probe, SIOCSIFFLAGS, struct.pack('16sH14x', b'lo', flags | IFF_UP))


def inference(uid, gid):
    """Serve /run/inference.sock for the agent's bridge; each connection becomes one stream."""
    api = port('agentproof.api')
    channel = Channel(lambda n: os.read(api, n), lambda data: write_all(api, data))
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind('/run/inference.sock')
    os.chown('/run/inference.sock', uid, gid)
    os.chmod('/run/inference.sock', 0o600)
    listener.listen()
    threading.Thread(target=channel.serve, daemon=True).start()

    def accept():
        while True:
            channel.attach(listener.accept()[0])
    threading.Thread(target=accept, daemon=True).start()


def resizes(console):
    tty = port('agentproof.tty')

    def follow():
        while (size := os.read(tty, 4)) and len(size) == 4:
            rows, cols = struct.unpack('>HH', size)
            fcntl.ioctl(console, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
    threading.Thread(target=follow, daemon=True).start()


def lead(worker):
    """Session leader: when it exits the kernel hangs up the console and drops output not yet
    sent, so it outlives the agent and drains the console first."""
    for number in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
        signal.signal(number, signal.SIG_IGN)
    os.closerange(3, 65536)
    code = os.waitstatus_to_exitcode(os.waitpid(worker, 0)[1])
    try:
        termios.tcdrain(1)
    except termios.error:
        pass  # The console is already gone; there is nothing left to save.
    os._exit(code if code >= 0 else 128 - code)


def agent(config, console, ctl):
    """Child: the agent's session on the console, the handshake on 3, then the guard."""
    try:
        os.setsid()
        fcntl.ioctl(console, termios.TIOCSCTTY, 0)
        for fd in (0, 1, 2):
            os.dup2(console, fd)
        worker = os.fork()
        if worker:
            lead(worker)
        if ctl == 3:  # dup2 onto itself would keep close-on-exec
            os.set_inheritable(3, True)
        else:
            os.dup2(ctl, 3)
        # Python ignores these; an ignored disposition would survive exec into the agent.
        for number in (signal.SIGPIPE, signal.SIGXFSZ):
            signal.signal(number, signal.SIG_DFL)
        os.closerange(4, 65536)
        os.setgroups([])
        os.setresgid(config['gid'], config['gid'], config['gid'])
        resource.setrlimit(resource.RLIMIT_NPROC, (config['tasks'], config['tasks']))
        os.setresuid(config['uid'], config['uid'], config['uid'])
        os.chdir('/work')
        env = {'PATH': config['path'], 'HOME': '/home/agent', 'USER': 'agent', 'LANG': 'C.UTF-8',
               'TERM': config['term'], 'COLORTERM': 'truecolor',
               # No Git transport, not even file://; the guest has no network device.
               'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0',
               'GIT_CONFIG_NOSYSTEM': '1'}
        if config['resume']:
            env['AGENTPROOF_RESUME'] = '1'
        os.execve('/guard', ['/guard', '--agent', '/usr/bin/python3', '-I', '/launch.py'], env)
    finally:
        os._exit(126)


def tools(paths):
    """The administrator's tool directories, read-only at their host paths."""
    libc = ctypes.CDLL(None, use_errno=True)
    for index, path in enumerate(paths):
        os.makedirs(path, mode=0o755, exist_ok=True)
        if libc.mount(f'tool{index}'.encode(), path.encode(), b'virtiofs', MS_RDONLY | MS_NOSUID | MS_NODEV, None):
            raise OSError(ctypes.get_errno(), f'mount {path}')


def job(config, console, ctl):
    """Child for a non-interactive session: the guard's job handshake rides on ctl (stdout), the
    agent's output on the console (stderr), matches the guard's --job mode."""
    try:
        os.setsid()
        null = os.open('/dev/null', os.O_RDONLY)
        os.dup2(null, 0)
        os.dup2(ctl, 1)
        os.dup2(console, 2)
        os.chdir('/work')
        os.setgroups([])
        os.setresgid(config['gid'], config['gid'], config['gid'])
        resource.setrlimit(resource.RLIMIT_NPROC, (config['tasks'], config['tasks']))
        os.setresuid(config['uid'], config['uid'], config['uid'])
        env = {'PATH': config['path'], 'HOME': '/tmp', 'USER': 'agent', 'LANG': 'C.UTF-8',
               'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0',
               'GIT_OPTIONAL_LOCKS': '0', 'GIT_CONFIG_NOSYSTEM': '1'}
        if config.get('demo'):
            argv = ['/guard', '--demo', config['demo'], config['folder']]
        else:
            argv = ['/guard', '/agent', *config['command']]
        os.execve('/guard', argv, env)
    finally:
        os._exit(126)


def main():
    config = json.loads(Path('/boot/config.json').read_text())
    CONSOLE_PORTS.extend(config.get('ports', ()))
    socket.sethostname('agentproof-vm')
    loopback()
    tools(config['tools'])
    ctl = port('agentproof.ctl')
    console = os.open('/dev/hvc0', os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    if config.get('mode') == 'job':
        child = os.fork()
        if child == 0:
            job(config, console, ctl)
    else:
        fcntl.ioctl(console, termios.TIOCSWINSZ, struct.pack('HHHH', config['rows'], config['cols'], 0, 0))
        resizes(console)
        if config['inference']:
            inference(config['uid'], config['gid'])
        child = os.fork()
        if child == 0:
            agent(config, console, ctl)
    # As PID 1, reap every orphan until the agent itself exits.
    while True:
        pid, status = os.waitpid(-1, 0)
        if pid == child:
            break
    code = os.waitstatus_to_exitcode(status)
    write_all(ctl, b'X' + bytes([code if code >= 0 else 128 - code]))
    # Wait for the host to take the status before the machine disappears.
    select.select([ctl], [], [], 5)
    os.sync()
    ctypes.CDLL(None, use_errno=True).reboot(RB_POWER_OFF)


if __name__ == '__main__':
    main()
