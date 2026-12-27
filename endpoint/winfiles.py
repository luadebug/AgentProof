"""No-reparse file reads, owner-only user ACLs and cross-process helper locks."""
import contextlib
import ctypes
from ctypes import wintypes as W
import msvcrt
import os
from pathlib import Path
import winipc

K, A = winipc.K, winipc.A
A.GetSecurityInfo.argtypes = [W.HANDLE, ctypes.c_int, W.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
A.GetAce.argtypes = [ctypes.c_void_p, W.DWORD, ctypes.POINTER(ctypes.c_void_p)]
A.SetFileSecurityW.argtypes = [W.LPCWSTR, W.DWORD, ctypes.c_void_p]
K.GetFileInformationByHandle.argtypes = [W.HANDLE, ctypes.c_void_p]
K.GetFinalPathNameByHandleW.argtypes = [W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD]
K.GetLongPathNameW.argtypes = [W.LPCWSTR, W.LPWSTR, W.DWORD]
K.LockFileEx.argtypes = [W.HANDLE, W.DWORD, W.DWORD, W.DWORD, W.DWORD, ctypes.c_void_p]
K.UnlockFileEx.argtypes = [W.HANDLE, W.DWORD, W.DWORD, W.DWORD, ctypes.c_void_p]


class Info(ctypes.Structure):
    _fields_ = [('attributes', W.DWORD), ('creation', W.FILETIME), ('access', W.FILETIME),
                ('write', W.FILETIME), ('volume', W.DWORD), ('size_high', W.DWORD), ('size_low', W.DWORD),
                ('links', W.DWORD), ('index_high', W.DWORD), ('index_low', W.DWORD)]


@contextlib.contextmanager
def pinned(path, access=0x80000000, directory=False):
    path = Path(path).absolute()
    handles = []
    shared = False

    def hold(entry, wanted):
        nonlocal shared
        handle = K.CreateFileW(str(entry), wanted, 3, None, 3, 0x02200000, None)
        if handle == winipc.INVALID and ctypes.get_last_error() == 32:
            # The running session keeps its workspace open with DELETE access: such an entry cannot be pinned.
            handle = K.CreateFileW(str(entry), wanted, 7, None, 3, 0x02200000, None)
            shared = True
        if handle == winipc.INVALID:
            raise ctypes.WinError(ctypes.get_last_error())
        handles.append(handle)
        return handle

    try:
        for ancestor in reversed(path.parents):
            handle = hold(ancestor, 0x80)
            info = Info()
            if not K.GetFileInformationByHandle(handle, ctypes.byref(info)) or info.attributes & 0x400:
                raise OSError('Links and reparse points are not supported')
        handle = hold(path, access | 0x20000 | 0x80)
        info = Info()
        if not K.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if bool(info.attributes & 0x10) != directory or info.attributes & 0x400 or (not directory and info.links != 1):
            raise OSError('Only unlinked regular files and directories are supported')
        if shared:  # An unpinned folder could have been swapped for a link: see where the handle really leads.
            real, expected = (ctypes.create_unicode_buffer(32768) for _ in range(2))
            if not K.GetFinalPathNameByHandleW(handle, real, 32768, 0) or \
                    not K.GetLongPathNameW(str(path), expected, 32768):
                raise ctypes.WinError(ctypes.get_last_error())
            if os.path.normcase(real.value.removeprefix('\\\\?\\')) != os.path.normcase(expected.value):
                raise OSError('Links and reparse points are not supported')
        yield handle
    finally:
        for handle in reversed(handles):
            K.CloseHandle(handle)


def identity(handle):
    owner, acl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    status = A.GetSecurityInfo(handle, 1, 5, ctypes.byref(owner), None, ctypes.byref(acl), None, ctypes.byref(descriptor))
    if status:
        raise ctypes.WinError(status)
    try:
        entries = []
        if not acl.value:
            raise OSError('Unrestricted security descriptor')
        count = ctypes.c_ushort.from_address(acl.value + 4).value
        for i in range(count):
            ace = ctypes.c_void_p()
            if not A.GetAce(acl, i, ctypes.byref(ace)):
                raise ctypes.WinError(ctypes.get_last_error())
            kind, flags = (ctypes.c_ubyte.from_address(ace.value + n).value for n in (0, 1))
            if kind == 0 and not flags & 8:
                entries.append((winipc.sid_text(ctypes.c_void_p(ace.value + 8)),
                                ctypes.c_uint.from_address(ace.value + 4).value))
            elif kind not in (0, 1):
                raise OSError('Unsupported configuration ACL')
        return winipc.sid_text(owner), entries
    finally:
        K.LocalFree(descriptor)


def secure(path, owner, managed=False, directory=False):
    with pinned(path, 0x80, directory) as handle:
        actual, entries = identity(handle)
    trusted = {owner, 'S-1-5-18', 'S-1-5-32-544'}
    if actual not in (trusted if managed else {owner}):
        return False
    # User credentials must be private; administrator profiles can be publicly readable, not writable.
    forbidden = 0x000d0116 if managed else 0x001f01ff
    return all(principal in trusted or not mask & forbidden for principal, mask in entries)


def private(path):
    owner = __import__('locations').account()
    descriptor = ctypes.c_void_p()
    if not A.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            f'O:{owner}G:{owner}D:P(A;OICI;FA;;;{owner})', 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not A.SetFileSecurityW(str(path), 0x80000004, descriptor):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        K.LocalFree(descriptor)


def read_bytes(path, limit):
    with pinned(path) as handle:
        buffer = ctypes.create_string_buffer(limit)
        count = W.DWORD()
        if not K.ReadFile(handle, buffer, limit, ctypes.byref(count), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer.raw[:count.value]


@contextlib.contextmanager
def lock(directory):
    file = Path(directory) / 'configure.lock'
    fd = os.open(file, os.O_RDWR | os.O_CREAT | os.O_BINARY, 0o600)
    private(file)
    handle = W.HANDLE(msvcrt.get_osfhandle(fd))
    overlap = winipc.Overlapped()
    try:
        if not K.LockFileEx(handle, 2, 0, 1, 0, ctypes.byref(overlap)):
            raise ctypes.WinError(ctypes.get_last_error())
        yield
    finally:
        K.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(overlap))
        os.close(fd)
