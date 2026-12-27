"""OS identities, isolated user configuration and administrator-policy fixtures."""
import ctypes
import json
import os
from pathlib import Path
import shutil
import sys
import subprocess
import textwrap

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import locations

account = locations.account


def isolated_env(home):
    if sys.platform == 'win32':
        return dict(os.environ, LOCALAPPDATA=str(home / 'state'), APPDATA=str(home / 'config'))
    return dict(os.environ, XDG_STATE_HOME=str(home / 'state'), XDG_CONFIG_HOME=str(home / 'config'))


def make_ca(root, host):
    """A temporary CA in ROOT and a server certificate for HOST and 127.0.0.1 signed by it, or None without the
    openssl CLI. Returns the CA file a client trusts through SSL_CERT_FILE; server.pem and server.key sit beside it."""
    # The PATH OpenSSL (the pixi environment's OpenSSL 3) comes first: macOS's /usr/bin/openssl is LibreSSL,
    # which has no -addext. On Windows the PATH of the environment starts with an MSYS OpenSSL that rewrites /CN=
    # arguments into file paths, so the native ones are named.
    if sys.platform == 'win32':
        candidates = [str(Path(os.environ[name]) / rest) for name, rest in
                      (('CONDA_PREFIX', 'Library/bin/openssl.exe'), ('ProgramFiles', 'Git/mingw64/bin/openssl.exe'))
                      if name in os.environ]
    else:
        candidates = [shutil.which('openssl'), shutil.which('openssl', path='/usr/bin:/bin')]
    openssl = next((path for path in candidates if path and Path(path).is_file()), None)
    if not openssl:
        return None
    env = dict(os.environ)
    if sys.platform == 'win32' and not env.get('OPENSSL_CONF'):
        # The conda Windows OpenSSL bakes an absolute default config path that does not exist on this guest.
        env['OPENSSL_CONF'] = os.devnull

    def run(*args):
        subprocess.run([openssl, *args], cwd=root, check=True, capture_output=True, env=env)
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2',
        '-subj', '/CN=AgentProof Test CA', '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    run('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-subj', '/CN=' + host)
    (root / 'ext.cnf').write_text(f'subjectAltName=DNS:{host},IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n'
                                  'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'
                                  'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
    run('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial',
        '-out', 'server.pem', '-days', '2', '-extfile', 'ext.cnf')
    return root / 'ca.pem'


PYTHON = r'C:\Program Files\Python314\python.exe' if sys.platform == 'win32' else sys.executable
STATE_NAME = 'AgentProof' if sys.platform == 'win32' else 'agentproof'


def private_directory(path):
    """A state directory the endpoint accepts: owned by and open only to the employee, like mode 0700."""
    if sys.platform == 'win32':
        # Python 3.13's mkdir(mode=0o700) grants SYSTEM, Administrators and OWNER RIGHTS explicitly, which the
        # endpoint refuses; a plain directory inherits them and /inheritance:r removes only inherited entries.
        path.mkdir(parents=True, exist_ok=True)
        subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r', f'*{account()}:(OI)(CI)F'],
                       check=True, capture_output=True)
        return
    path.mkdir(mode=0o700, parents=True, exist_ok=True)


def allow_desktop(sid):
    """Let an AppContainer initialise user32/ole32: they need its inherited window station and desktop.

    Without the grant user32/gdi32 fail DllMain (error 1114), and anything linking ole32 - python's
    _ctypes and _ssl - cannot load inside the container.
    """
    from ctypes import wintypes as W
    user32 = ctypes.WinDLL('user32', use_last_error=True)
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)

    class Trustee(ctypes.Structure):
        _fields_ = [('MultipleTrustee', ctypes.c_void_p), ('MultipleTrusteeOperation', W.DWORD),
                    ('TrusteeForm', W.DWORD), ('TrusteeType', W.DWORD), ('ptstrName', ctypes.c_void_p)]

    class ExplicitAccess(ctypes.Structure):
        _fields_ = [('AccessPermissions', W.DWORD), ('AccessMode', W.DWORD), ('Inheritance', W.DWORD),
                    ('Trustee', Trustee)]

    text = ctypes.c_wchar_p()
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
    if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    psid = ctypes.c_void_p()
    advapi.ConvertStringSidToSidW.argtypes = [W.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    try:
        if not advapi.ConvertStringSidToSidW(text.value, ctypes.byref(psid)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.LocalFree(text)
    entry = ExplicitAccess()
    entry.AccessPermissions = 0x10000000  # GENERIC_ALL
    entry.AccessMode = 2  # GRANT_ACCESS
    entry.Trustee.TrusteeForm = 0  # TRUSTEE_IS_SID
    entry.Trustee.TrusteeType = 0
    entry.Trustee.ptstrName = psid
    user32.GetProcessWindowStation.restype = W.HANDLE
    user32.GetThreadDesktop.restype = W.HANDLE
    user32.GetThreadDesktop.argtypes = [W.DWORD]
    kernel.GetCurrentThreadId.restype = W.DWORD
    advapi.GetSecurityInfo.argtypes = [W.HANDLE, W.DWORD, W.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
                                       ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetSecurityInfo.restype = W.DWORD
    advapi.SetEntriesInAclW.argtypes = [W.ULONG, ctypes.POINTER(ExplicitAccess), ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_void_p)]
    advapi.SetEntriesInAclW.restype = W.DWORD
    advapi.SetSecurityInfo.argtypes = [W.HANDLE, W.DWORD, W.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_void_p, ctypes.c_void_p]
    advapi.SetSecurityInfo.restype = W.DWORD
    for obj in (user32.GetProcessWindowStation(), user32.GetThreadDesktop(kernel.GetCurrentThreadId())):
        if not obj:
            continue
        descriptor, dacl, acl = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        if advapi.GetSecurityInfo(obj, 7, 0x4, None, None, ctypes.byref(dacl), None, ctypes.byref(descriptor)) != 0:
            continue
        if advapi.SetEntriesInAclW(1, ctypes.byref(entry), dacl, ctypes.byref(acl)) == 0:
            advapi.SetSecurityInfo(obj, 7, 0x4, None, None, acl, None)
        kernel.LocalFree(acl)
        kernel.LocalFree(descriptor)
    kernel.LocalFree(psid)


def native(source):
    """A real native workload, including helpers for assertions inside the sandbox."""
    prelude = '''
import ctypes, errno, json, os, shutil, socket, subprocess, sys, time
from pathlib import Path

def denied(operation):
    try:
        operation()
    except OSError:
        return
    raise AssertionError("Protected operation unexpectedly succeeded")

def absent(path):
    try:
        Path(path).stat()
    except OSError:
        return
    raise AssertionError("Host object is visible: " + str(path))
'''
    return [PYTHON, '-B', '-c', textwrap.dedent(prelude) + '\n' + textwrap.dedent(source)]


def acl(path, principal, rights='R', *, deny=False):
    """Change the real NTFS ACL of a disposable fixture, not Python's DOS readonly bit."""
    subprocess.run(['icacls', str(path), '/deny' if deny else '/grant', f'*{principal}:{rights}'],
                   check=True, capture_output=True)


def revoke(path, principal):
    """Remove every explicit grant and denial a test added for one principal."""
    subprocess.run(['icacls', str(path), '/remove', f'*{principal}'], check=True, capture_output=True)


def sddl(path):
    """The owner and DACL of a file as SDDL, read independently of the endpoint helpers."""
    from ctypes import wintypes as W
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32')
    advapi.GetNamedSecurityInfoW.argtypes = [W.LPCWSTR, ctypes.c_int, W.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, W.DWORD, W.DWORD, ctypes.POINTER(W.LPWSTR), ctypes.c_void_p]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    descriptor, text = ctypes.c_void_p(), W.LPWSTR()
    status = advapi.GetNamedSecurityInfoW(str(path), 1, 1 | 4, None, None, None, None, ctypes.byref(descriptor))
    if status:
        raise ctypes.WinError(status)
    try:
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 1 | 4,
                                                                         ctypes.byref(text), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return text.value
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)


def private_acl(test, path):
    """Owned by the employee, and no effective allow entry for anyone but the owner, SYSTEM or Administrators."""
    import re
    text = sddl(path)
    test.assertEqual(re.match(r'O:([^:]+?)D:', text).group(1), account(), text)
    for ace in re.findall(r'\(([^)]*)\)', text.partition('D:')[2]):
        kind, flags, _, _, _, principal = ace.split(';')[:6]
        if kind == 'A' and 'IO' not in flags:
            test.assertIn(principal, {account(), 'SY', 'BA', 'OW'}, text)
    return text


class Changes:
    """Subtree write notification armed before a workload, including transient mutations."""
    def __init__(self, directory):
        from ctypes import wintypes as W
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.kernel.FindFirstChangeNotificationW.argtypes = [W.LPCWSTR, W.BOOL, W.DWORD]
        self.kernel.FindFirstChangeNotificationW.restype = W.HANDLE
        self.kernel.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
        self.kernel.FindCloseChangeNotification.argtypes = [W.HANDLE]
        self.handle = self.kernel.FindFirstChangeNotificationW(str(directory), True, 0x15f)
        if self.handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())

    def changed(self):
        result = self.kernel.WaitForSingleObject(self.handle, 0)
        if result == 0xffffffff:
            raise ctypes.WinError(ctypes.get_last_error())
        return result == 0

    def close(self):
        self.kernel.FindCloseChangeNotification(self.handle)


class Container:
    """Native lowbox fixture for broker clients; never disables peer authentication."""
    def __init__(self, name, runtime):
        from ctypes import wintypes as W
        self.W = W
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.userenv = ctypes.WinDLL('userenv', use_last_error=True)
        self.advapi = ctypes.WinDLL('advapi32', use_last_error=True)
        self.name = 'AgentProof.' + name
        self.sid = ctypes.c_void_p()
        create = self.userenv.CreateAppContainerProfile
        create.argtypes = [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, ctypes.c_void_p, W.DWORD,
                           ctypes.POINTER(ctypes.c_void_p)]
        status = create(self.name, 'AgentProof test', 'Disposable broker client', None, 0, ctypes.byref(self.sid))
        if status < 0:
            raise OSError(f'CreateAppContainerProfile: {status:#x}')
        self.runtime = Path(runtime)
        self.runtime.mkdir()
        text = W.LPWSTR()
        self.advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(W.LPWSTR)]
        self.kernel.LocalFree.argtypes = [ctypes.c_void_p]
        if not self.advapi.ConvertSidToStringSidW(self.sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            self.principal = text.value
        finally:
            self.kernel.LocalFree(text)
        # Traverse only our disposable ancestors, read only the fixture runtime.
        acl(self.runtime.parent, self.principal, 'RX')
        acl(self.runtime, self.principal, '(OI)(CI)RX')
        allow_desktop(self.sid)

    def run(self, source, *, data=b'', env=None, timeout=20):
        """Run one AppContainer process to completion with file-backed standard handles."""
        import msvcrt
        K = self.kernel
        with tempfile_io(data) as files:
            pi = self._create(source, [msvcrt.get_osfhandle(f.fileno()) for f in files], env)
            try:
                if K.WaitForSingleObject(pi.process, timeout * 1000) != 0:
                    K.TerminateProcess(pi.process, 125)
                    K.WaitForSingleObject(pi.process, 5000)
                    raise TimeoutError('AppContainer test client timed out')
                status = self.W.DWORD()
                if not K.GetExitCodeProcess(pi.process, ctypes.byref(status)):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                K.CloseHandle(pi.thread)
                K.CloseHandle(pi.process)
            _, output_file, error_file = files
            output_file.seek(0)
            error_file.seek(0)
            # Python 3.14's getpath warns when GetFinalPathNameByHandleW is denied, as it is in an AppContainer.
            stderr = b''.join(line for line in error_file.read().splitlines(keepends=True)
                              if not line.startswith(b'Failed to find real location of '))
            return subprocess.CompletedProcess(source, status.value, output_file.read(), stderr)

    def start(self, source, *, env=None):
        """Start a long-lived AppContainer process whose stdout is a real pipe."""
        import msvcrt
        import tempfile
        reader, writer = os.pipe()
        error = tempfile.TemporaryFile()
        try:
            with tempfile_io(b'') as (source_file, _, _):
                pi = self._create(source, [msvcrt.get_osfhandle(source_file.fileno()),
                                           msvcrt.get_osfhandle(writer),
                                           msvcrt.get_osfhandle(error.fileno())], env)
        except BaseException:
            os.close(reader)
            error.close()
            raise
        finally:
            os.close(writer)
        self.kernel.CloseHandle(pi.thread)
        return Background(self.kernel, pi.process, os.fdopen(reader, 'rb', buffering=0), error)

    def _create(self, source, handles, env):
        """Create a real AppContainer process that inherits only the listed standard handles."""
        W, K = self.W, self.kernel

        class Capabilities(ctypes.Structure):
            _fields_ = [('sid', ctypes.c_void_p), ('capabilities', ctypes.c_void_p),
                        ('count', W.DWORD), ('reserved', W.DWORD)]

        class Startup(ctypes.Structure):
            _fields_ = [('cb', W.DWORD), ('reserved', W.LPWSTR), ('desktop', W.LPWSTR), ('title', W.LPWSTR),
                        ('x', W.DWORD), ('y', W.DWORD), ('cx', W.DWORD), ('cy', W.DWORD),
                        ('chars_x', W.DWORD), ('chars_y', W.DWORD), ('fill', W.DWORD), ('flags', W.DWORD),
                        ('show', W.WORD), ('reserved_size', W.WORD), ('reserved_ptr', ctypes.c_void_p),
                        ('stdin', W.HANDLE), ('stdout', W.HANDLE), ('stderr', W.HANDLE)]

        class StartupEx(ctypes.Structure):
            _fields_ = [('startup', Startup), ('attributes', ctypes.c_void_p)]

        class Process(ctypes.Structure):
            _fields_ = [('process', W.HANDLE), ('thread', W.HANDLE), ('pid', W.DWORD), ('tid', W.DWORD)]

        handles = (W.HANDLE * len(handles))(*handles)
        for handle in handles:
            os.set_handle_inheritable(handle, True)
        K.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, W.DWORD, W.DWORD,
                                                        ctypes.POINTER(ctypes.c_size_t)]
        K.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, W.DWORD, ctypes.c_size_t,
                                                ctypes.c_void_p, ctypes.c_size_t,
                                                ctypes.c_void_p, ctypes.c_void_p]
        K.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
        K.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                    W.BOOL, W.DWORD, ctypes.c_void_p, W.LPCWSTR,
                                    ctypes.c_void_p, ctypes.POINTER(Process)]
        K.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
        K.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
        K.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
        K.CloseHandle.argtypes = [W.HANDLE]
        size = ctypes.c_size_t()
        K.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
        attributes = ctypes.create_string_buffer(size.value)
        if not K.InitializeProcThreadAttributeList(attributes, 2, 0, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            caps = Capabilities(self.sid, None, 0, 0)
            for key, value in ((0x20009, caps), (0x20002, handles)):
                if not K.UpdateProcThreadAttribute(attributes, 0, key, ctypes.byref(value),
                                                   ctypes.sizeof(value), None, None):
                    raise ctypes.WinError(ctypes.get_last_error())
            startup = StartupEx(Startup(cb=ctypes.sizeof(StartupEx), flags=0x100,
                                        stdin=handles[0], stdout=handles[1], stderr=handles[2]),
                                ctypes.cast(attributes, ctypes.c_void_p))
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline([PYTHON, '-I', '-c', source]))
            environment = dict(os.environ if env is None else env)
            block = ctypes.create_unicode_buffer('\0'.join(f'{k}={v}' for k, v in
                                                           sorted(environment.items())) + '\0\0')
            pi = Process()
            if not K.CreateProcessW(PYTHON, command, None, None, True, 0x80000 | 0x400,
                                    block, str(self.runtime), ctypes.byref(startup), ctypes.byref(pi)):
                raise ctypes.WinError(ctypes.get_last_error())
            return pi
        finally:
            for handle in handles:
                os.set_handle_inheritable(handle, False)
            K.DeleteProcThreadAttributeList(attributes)

    def close(self):
        self.userenv.DeleteAppContainerProfile.argtypes = [self.W.LPCWSTR]
        self.advapi.FreeSid.argtypes = [ctypes.c_void_p]
        self.advapi.FreeSid(self.sid)
        status = self.userenv.DeleteAppContainerProfile(self.name)
        if status < 0:
            raise OSError(f'DeleteAppContainerProfile: {status:#x}')


class Background:
    """A running AppContainer process; shaped like Popen for the tests' cleanup loops."""
    stdin = stdout = stderr = None

    def __init__(self, kernel, process, output, error):
        self.kernel, self.process, self.output, self.error = kernel, process, output, error

    def readline(self, timeout=10):
        import queue
        import threading
        lines = queue.Queue(maxsize=1)
        threading.Thread(target=lambda: lines.put(self.output.readline()), daemon=True).start()
        return lines.get(timeout=timeout)

    def kill(self):
        if self.process:
            self.kernel.TerminateProcess(self.process, 125)

    def wait(self):
        if self.process:
            self.kernel.WaitForSingleObject(self.process, 0xffffffff)
            self.kernel.CloseHandle(self.process)
            self.process = None
            self.output.close()
            self.error.close()


def tempfile_io(data):
    import contextlib
    import tempfile

    @contextlib.contextmanager
    def files():
        with tempfile.TemporaryFile() as source, tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as error:
            source.write(data)
            source.seek(0)
            yield source, output, error
    return files()


def processes():
    """Every Windows process as (pid, parent pid, image name), read with Toolhelp."""
    from ctypes import wintypes as W

    class Entry(ctypes.Structure):
        _fields_ = [('dwSize', W.DWORD), ('cntUsage', W.DWORD), ('th32ProcessID', W.DWORD),
                    ('th32DefaultHeapID', ctypes.c_size_t), ('th32ModuleID', W.DWORD), ('cntThreads', W.DWORD),
                    ('th32ParentProcessID', W.DWORD), ('pcPriClassBase', W.LONG), ('dwFlags', W.DWORD),
                    ('szExeFile', W.WCHAR * 260)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = W.HANDLE
    kernel.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
    kernel.Process32FirstW.argtypes = kernel.Process32NextW.argtypes = [W.HANDLE, ctypes.c_void_p]
    kernel.CloseHandle.argtypes = [W.HANDLE]
    snapshot = kernel.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snapshot == W.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    entry, rows = Entry(dwSize=ctypes.sizeof(Entry)), []
    try:
        found = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while found:
            rows.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
            found = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return rows


def command_line(pid):
    """The command line another process of this user was started with, or None once it is gone."""
    from ctypes import wintypes as W

    class Text(ctypes.Structure):
        _fields_ = [('Length', W.USHORT), ('MaximumLength', W.USHORT), ('Buffer', ctypes.c_void_p)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    ntdll = ctypes.WinDLL('ntdll')
    kernel.OpenProcess.restype = W.HANDLE
    kernel.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
    kernel.CloseHandle.argtypes = [W.HANDLE]
    ntdll.NtQueryInformationProcess.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.ULONG,
                                                ctypes.POINTER(W.ULONG)]
    process = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not process:
        return None
    try:
        size = W.ULONG()
        ntdll.NtQueryInformationProcess(process, 60, None, 0, ctypes.byref(size))  # ProcessCommandLineInformation
        buffer = ctypes.create_string_buffer(max(size.value, ctypes.sizeof(Text)))
        if ntdll.NtQueryInformationProcess(process, 60, buffer, len(buffer), ctypes.byref(size)):
            return None
        text = Text.from_buffer(buffer)
        return ctypes.wstring_at(text.Buffer, text.Length // 2)
    finally:
        kernel.CloseHandle(process)


def wrapped(change, *args):
    """A command prefix that changes only a wrapper process, whose children inherit the change (Windows)."""
    return (PYTHON, '-I', str(Path(__file__).resolve()), change, *map(str, args), '--')


def _enter_job():
    # A process already in a job cannot join a job with UI limits, the way a session's sandbox job is built.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateJobObjectW.restype = ctypes.c_void_p
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    job = kernel.CreateJobObjectW(None, None)
    # JOB_OBJECT_UILIMIT_EXITWINDOWS: any UI limit prevents nesting, and this one leaves the desktop usable.
    limit = ctypes.c_uint32(0x80)
    if not job or not kernel.SetInformationJobObject(job, 4, ctypes.byref(limit), 4) or \
            not kernel.AssignProcessToJobObject(job, ctypes.c_void_p(-1)):
        raise ctypes.WinError(ctypes.get_last_error())


def _mask_nul(stand_in):
    # A private device map, shadowing the global one, where NUL names an ordinary file without an AppContainer grant.
    from ctypes import wintypes
    ntdll = ctypes.WinDLL('ntdll')

    class Text(ctypes.Structure):
        _fields_ = [('Length', wintypes.USHORT), ('MaximumLength', wintypes.USHORT), ('Buffer', wintypes.LPWSTR)]

    class Attributes(ctypes.Structure):
        _fields_ = [('Length', wintypes.ULONG), ('RootDirectory', wintypes.HANDLE),
                    ('ObjectName', ctypes.POINTER(Text)), ('Attributes', wintypes.ULONG),
                    ('SecurityDescriptor', ctypes.c_void_p), ('SecurityQualityOfService', ctypes.c_void_p)]

    def text(value):
        return Text(len(value) * 2, len(value) * 2, value)

    def attributes(name=None, root=None):
        return Attributes(ctypes.sizeof(Attributes), root, ctypes.pointer(name) if name else None, 0x40, None, None)

    def check(status, operation):
        if status:
            raise OSError(f'{operation}: NTSTATUS 0x{status & 0xffffffff:08x}')

    # Prototypes matter: ctypes defaults to 32-bit results and arguments, which truncates handles.
    ntdll.NtCreateDirectoryObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
    ntdll.NtCreateSymbolicLinkObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
    ntdll.NtSetInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    ntdll.NtCreateDirectoryObject.restype = ntdll.NtCreateSymbolicLinkObject.restype = \
        ntdll.NtSetInformationProcess.restype = ctypes.c_long
    directory, link = ctypes.c_void_p(), ctypes.c_void_p()
    check(ntdll.NtCreateDirectoryObject(ctypes.byref(directory), 0xF000F, ctypes.byref(attributes())),
          'Create device map')
    target = text('\\GLOBAL??\\' + str(Path(stand_in).resolve()))
    check(ntdll.NtCreateSymbolicLinkObject(ctypes.byref(link), 0xF0001, ctypes.byref(attributes(text('NUL'), directory)),
                                           ctypes.byref(target)), 'Replace NUL')
    handle = ctypes.c_void_p(directory.value)
    check(ntdll.NtSetInformationProcess(wintypes.HANDLE(-1), 23, ctypes.byref(handle),
                                        ctypes.sizeof(wintypes.HANDLE)), 'Set device map')
    return directory


def _run_with_map(command, directory):
    """The device map is per process, not inherited: start the child suspended, set its map, then resume it."""
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    ntdll = ctypes.WinDLL('ntdll')

    class Startup(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('reserved', wintypes.LPWSTR), ('desktop', wintypes.LPWSTR),
                    ('title', wintypes.LPWSTR), ('x', wintypes.DWORD), ('y', wintypes.DWORD),
                    ('xsize', wintypes.DWORD), ('ysize', wintypes.DWORD), ('xcount', wintypes.DWORD),
                    ('ycount', wintypes.DWORD), ('fill', wintypes.DWORD), ('flags', wintypes.DWORD),
                    ('show', wintypes.WORD), ('cbr', wintypes.WORD), ('reserved2', ctypes.c_void_p),
                    ('stdin', wintypes.HANDLE), ('stdout', wintypes.HANDLE), ('stderr', wintypes.HANDLE)]

    class Process(ctypes.Structure):
        _fields_ = [('process', wintypes.HANDLE), ('thread', wintypes.HANDLE),
                    ('pid', wintypes.DWORD), ('tid', wintypes.DWORD)]

    kernel.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                      wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                                      ctypes.c_void_p, ctypes.c_void_p]
    kernel.CreateProcessW.restype = wintypes.BOOL
    kernel.GetStdHandle.argtypes = [wintypes.DWORD]
    kernel.GetStdHandle.restype = wintypes.HANDLE
    kernel.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    ntdll.NtSetInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    ntdll.NtSetInformationProcess.restype = ctypes.c_long
    line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
    startup = Startup(cb=ctypes.sizeof(Startup), flags=0x100)  # STARTF_USESTDHANDLES
    startup.stdin, startup.stdout, startup.stderr = (kernel.GetStdHandle(-10), kernel.GetStdHandle(-11),
                                                     kernel.GetStdHandle(-12))
    info = Process()
    if not kernel.CreateProcessW(command[0], line, None, None, True, 0x00000004, None, None,
                                 ctypes.byref(startup), ctypes.byref(info)):  # CREATE_SUSPENDED
        raise OSError(ctypes.get_last_error(), 'Start wrapped child')
    try:
        handle = ctypes.c_void_p(directory.value)
        status = ntdll.NtSetInformationProcess(info.process, 23, ctypes.byref(handle),
                                               ctypes.sizeof(wintypes.HANDLE))
        if status:
            raise OSError(f'Set child device map: NTSTATUS 0x{status & 0xffffffff:08x}')
        kernel.ResumeThread(info.thread)
        kernel.WaitForSingleObject(info.process, 0xFFFFFFFF)
        code = wintypes.DWORD()
        kernel.GetExitCodeProcess(info.process, ctypes.byref(code))
        return code.value
    finally:
        kernel.CloseHandle(info.thread)
        kernel.CloseHandle(info.process)


class Administrator:
    """Linux overlays a private /etc; elsewhere an administrator lends the test account the real directory."""
    def __init__(self, scratch):
        self.saved = {}
        self.preexec = None
        if sys.platform == 'linux':
            layer = Path(scratch) / 'etc'
            self.dir = layer / 'agentproof'
            self.dir.mkdir(parents=True, exist_ok=True)

            def setup():
                libc = ctypes.CDLL(None, use_errno=True)
                uid, gid = os.getuid(), os.getgid()
                if libc.unshare(0x10000000 | 0x20000):
                    raise OSError(ctypes.get_errno(), 'unshare')
                Path('/proc/self/setgroups').write_text('deny')
                Path('/proc/self/uid_map').write_text(f'{uid} {uid} 1')
                Path('/proc/self/gid_map').write_text(f'{gid} {gid} 1')
                if libc.mount(None, b'/', None, 0x40000 | 0x4000, None):
                    raise OSError(ctypes.get_errno(), 'private mounts')
                if libc.mount(b'overlay', b'/etc', b'overlay', 1, f'lowerdir={layer}:/etc'.encode()):
                    raise OSError(ctypes.get_errno(), 'administrator policy')
            self.preexec = setup
        else:
            self.dir = locations.SYSTEM

    def write(self, name, value):
        file = self.dir / name
        if sys.platform != 'linux' and file not in self.saved:
            self.saved[file] = file.read_bytes() if file.exists() else None
        file.write_text(json.dumps(value), encoding='utf-8')
        return file

    def cleanup(self):
        for file, content in self.saved.items():
            if content is None:
                file.unlink(missing_ok=True)
            else:
                file.write_bytes(content)
        self.saved.clear()


if __name__ == '__main__':
    # The wrapper behind wrapped(): standard handles pass through, never reopened through the changed process.
    change, *rest = sys.argv[1:]
    split = rest.index('--')
    command = rest[split + 1:]
    if change == 'nul':
        sys.exit(_run_with_map(command, _mask_nul(*rest[:split])))
    {'job': _enter_job}[change](*rest[:split])
    sys.exit(subprocess.call(command, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr))
