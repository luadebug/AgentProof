"""Byte-stream named pipes with bounded overlapped I/O and AppContainer peer checks."""
import ctypes
from ctypes import wintypes as W
import io
import json
import socket
import socketserver
import time
import queue
import threading

K = ctypes.WinDLL('kernel32', use_last_error=True)
A = ctypes.WinDLL('advapi32', use_last_error=True)
U = ctypes.WinDLL('userenv', use_last_error=True)
INVALID = ctypes.c_void_p(-1).value
for name in ('CreateFileW', 'CreateNamedPipeW', 'CreateEventW', 'OpenProcess', 'GetCurrentProcess'):
    getattr(K, name).restype = W.HANDLE
K.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
K.CreateNamedPipeW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.DWORD, W.DWORD, W.DWORD, W.DWORD, ctypes.c_void_p]
K.CreateEventW.argtypes = [ctypes.c_void_p, W.BOOL, W.BOOL, W.LPCWSTR]
K.CloseHandle.argtypes = [W.HANDLE]
K.DuplicateHandle.argtypes = [W.HANDLE, W.HANDLE, W.HANDLE, ctypes.POINTER(W.HANDLE), W.DWORD, W.BOOL, W.DWORD]
K.ReadFile.argtypes = [W.HANDLE, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD), ctypes.c_void_p]
K.WriteFile.argtypes = K.ReadFile.argtypes
K.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
K.GetOverlappedResult.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.POINTER(W.DWORD), W.BOOL]
K.CancelIoEx.argtypes = [W.HANDLE, ctypes.c_void_p]
K.ConnectNamedPipe.argtypes = [W.HANDLE, ctypes.c_void_p]
K.DisconnectNamedPipe.argtypes = [W.HANDLE]
K.GetNamedPipeClientProcessId.argtypes = [W.HANDLE, ctypes.POINTER(W.ULONG)]
K.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
A.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, ctypes.POINTER(W.HANDLE)]
A.GetTokenInformation.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD)]
A.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(W.LPWSTR)]
K.LocalFree.argtypes = [ctypes.c_void_p]
U.DeriveAppContainerSidFromAppContainerName.argtypes = [W.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
A.FreeSid.argtypes = [ctypes.c_void_p]
A.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [W.LPCWSTR, W.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(W.DWORD)]


class Overlapped(ctypes.Structure):
    _fields_ = [('internal', ctypes.c_size_t), ('high', ctypes.c_size_t), ('offset', W.DWORD),
                ('offset_high', W.DWORD), ('event', W.HANDLE)]


class SecurityAttributes(ctypes.Structure):
    _fields_ = [('length', W.DWORD), ('descriptor', ctypes.c_void_p), ('inherit', W.BOOL)]


def sid_text(sid):
    result = W.LPWSTR()
    if not A.ConvertSidToStringSidW(sid, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return result.value
    finally:
        K.LocalFree(result)


def profile_sid(session):
    sid = ctypes.c_void_p()
    status = U.DeriveAppContainerSidFromAppContainerName('AgentProof.' + session, ctypes.byref(sid))
    if status < 0:
        raise OSError('Cannot derive AppContainer SID')
    try:
        return sid_text(sid)
    finally:
        A.FreeSid(sid)


def token_value(token, kind):
    size = W.DWORD()
    A.GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(size.value)
    if not A.GetTokenInformation(token, kind, buffer, size, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer


class _File(io.RawIOBase):
    def __init__(self, pipe, writing=False):
        super().__init__()
        self.pipe, self.writing = pipe, writing

    def readable(self):
        return not self.writing

    def writable(self):
        return self.writing

    def readinto(self, buffer):
        data = self.pipe.recv(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def write(self, buffer):
        self.pipe.sendall(buffer)
        return len(buffer)


class Pipe:
    def __init__(self, handle, server=False):
        self.handle, self.server = handle, server
        self.timeout = 10

    def _io(self, function, buffer, size):
        event = K.CreateEventW(None, True, False, None)
        if not event:
            raise ctypes.WinError(ctypes.get_last_error())
        overlap = Overlapped(event=event)
        transferred = W.DWORD()
        try:
            ok = function(self.handle, buffer, size, ctypes.byref(transferred), ctypes.byref(overlap))
            if not ok:
                error = ctypes.get_last_error()
                if error in (109, 232, 233):  # broken/no-data/disconnected pipe
                    return 0
                if error != 997:
                    raise ctypes.WinError(error)
                wait = K.WaitForSingleObject(event, max(1, int(self.timeout * 1000)))
                if wait != 0:
                    K.CancelIoEx(self.handle, ctypes.byref(overlap))
                    K.GetOverlappedResult(self.handle, ctypes.byref(overlap), ctypes.byref(transferred), True)
                    raise TimeoutError('Inference pipe deadline exceeded')
                if not K.GetOverlappedResult(self.handle, ctypes.byref(overlap), ctypes.byref(transferred), False):
                    error = ctypes.get_last_error()
                    if error in (109, 232, 233):
                        return 0
                    raise ctypes.WinError(error)
            return transferred.value
        finally:
            K.CloseHandle(event)

    def recv(self, size):
        buffer = ctypes.create_string_buffer(size)
        count = self._io(K.ReadFile, buffer, size)
        return buffer.raw[:count]

    def sendall(self, data):
        buffer = bytes(data)
        while buffer:
            n = self._io(K.WriteFile, ctypes.c_char_p(buffer), len(buffer))
            if not n:
                raise BrokenPipeError('Inference pipe disconnected')
            buffer = buffer[n:]

    def makefile(self, mode, buffering=-1):
        raw = _File(self, 'w' in mode)
        if buffering == 0:
            return raw
        size = io.DEFAULT_BUFFER_SIZE if buffering < 0 else buffering
        return io.BufferedWriter(raw, size) if 'w' in mode else io.BufferedReader(raw, size)

    def settimeout(self, timeout):
        self.timeout = timeout

    def shutdown(self, how):
        # Byte pipes cannot half-close; a full shutdown cancels any pending overlapped I/O.
        if how == socket.SHUT_RDWR and self.handle is not None:
            K.CancelIoEx(self.handle, None)

    def close(self):
        if self.handle is not None:
            if self.server:
                K.DisconnectNamedPipe(self.handle)
            K.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def verify(self, owner, package):
        pid = W.ULONG()
        if not K.GetNamedPipeClientProcessId(self.handle, ctypes.byref(pid)):
            return False
        process = K.OpenProcess(0x1000, False, pid.value)
        if not process:
            return False
        token = W.HANDLE()
        try:
            if not A.OpenProcessToken(process, 8, ctypes.byref(token)):
                return False
            user = token_value(token, 1)
            container = token_value(token, 29)
            if not ctypes.c_uint.from_buffer(container).value:
                return False
            app = token_value(token, 31)
            return (sid_text(ctypes.c_void_p.from_buffer(user)) == owner and
                    sid_text(ctypes.c_void_p.from_buffer(app)) == package)
        except OSError:
            return False
        finally:
            if token:
                K.CloseHandle(token)
            K.CloseHandle(process)


def connect(marker):
    name = json.loads(marker.read_text(encoding='utf-8'))['pipe']
    deadline = time.monotonic() + 10
    while True:
        handle = K.CreateFileW(name, 0xc0000000, 0, None, 3, 0x40000000 | 0x100000, None)
        if handle != INVALID:
            return Pipe(handle)
        error = ctypes.get_last_error()
        if error != 231 or time.monotonic() >= deadline:
            raise ctypes.WinError(error)
        time.sleep(0.01)


def tcp_connection(address, timeout, source_address=None):
    """Bound Windows DNS without process-wide signals; never connect after the DNS deadline."""
    deadline = time.monotonic() + timeout
    result = queue.Queue(maxsize=1)
    def resolve():
        try:
            result.put((socket.getaddrinfo(address[0], address[1], 0, socket.SOCK_STREAM), None))
        except OSError as error:
            result.put((None, error))
    threading.Thread(target=resolve, daemon=True).start()
    try:
        addresses, error = result.get(timeout=timeout)
    except queue.Empty:
        raise TimeoutError('Inference DNS deadline exceeded') from None
    if error:
        raise error
    last = None
    for family, kind, protocol, _, endpoint in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Inference connect deadline exceeded')
        client = socket.socket(family, kind, protocol)
        try:
            client.settimeout(remaining)
            if source_address:
                client.bind(source_address)
            client.connect(endpoint)
            return client
        except OSError as error:
            client.close()
            last = error
    raise last or OSError('Inference host has no usable addresses')


class PipeServer(socketserver.BaseServer):
    def __init__(self, address, handler):
        self.address = address
        self.owner = __import__('locations').account()
        self.package = profile_sid(address.parent.name)
        self.name = r'\\.\pipe\agentproof-' + address.parent.name
        self.stopping = False
        super().__init__(str(address), handler)
        self.pending = self._new_pipe()
        address.write_text(json.dumps({'pipe': self.name}), encoding='utf-8')

    def _new_pipe(self):
        descriptor = ctypes.c_void_p()
        sddl = f'D:P(A;;GA;;;{self.owner})(A;;GRGW;;;{self.package})'
        if not A.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            sa = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            handle = K.CreateNamedPipeW(self.name, 3 | 0x40000000 | 0x80000, 8, 1, 65536, 65536, 0, ctypes.byref(sa))
            if handle == INVALID:
                raise ctypes.WinError(ctypes.get_last_error())
            return Pipe(handle, True)
        finally:
            K.LocalFree(descriptor)

    def serve_forever(self, poll_interval=0.5):
        while not self.stopping:
            client = self.pending
            event = K.CreateEventW(None, True, False, None)
            overlap = Overlapped(event=event)
            connected = False
            try:
                ok = K.ConnectNamedPipe(client.handle, ctypes.byref(overlap))
                error = 0 if ok else ctypes.get_last_error()
                if error == 535:
                    connected = True
                elif error == 997:
                    connected = K.WaitForSingleObject(event, 500) == 0
                    if not connected:
                        K.CancelIoEx(client.handle, ctypes.byref(overlap))
                        n = W.DWORD()
                        K.GetOverlappedResult(client.handle, ctypes.byref(overlap), ctypes.byref(n), True)
                elif error:
                    raise ctypes.WinError(error)
                else:
                    connected = True
            finally:
                K.CloseHandle(event)
            if not connected:
                continue
            duplicate = W.HANDLE()
            if not K.DuplicateHandle(K.GetCurrentProcess(), self.pending.handle, K.GetCurrentProcess(),
                                     ctypes.byref(duplicate), 0, False, 2):
                raise ctypes.WinError(ctypes.get_last_error())
            client = Pipe(duplicate.value, True)
            try:
                if self.verify_request(client, None):
                    self.finish_request(client, None)
            except Exception:
                self.handle_error(client, None)
            finally:
                # Retain the first-instance listener handle so the pipe name cannot be squatted
                # between requests. Disconnect permits another client even if the old client lingers.
                client.close()

    def server_close(self):
        self.stopping = True
        self.pending.close()
        self.address.unlink(missing_ok=True)

    def verify_request(self, client, address):
        return client.verify(self.owner, self.package)

    def shutdown_request(self, request):
        request.close()
