"""Kernel process inventory: executable names and token package SIDs, never arguments or environment."""
import ctypes
from ctypes import wintypes as W
from pathlib import Path
import winipc

K, A = winipc.K, winipc.A
K.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
K.CreateToolhelp32Snapshot.restype = W.HANDLE


class Entry(ctypes.Structure):
    _fields_ = [('size', W.DWORD), ('usage', W.DWORD), ('pid', W.DWORD), ('heap', ctypes.c_size_t),
                ('module', W.DWORD), ('threads', W.DWORD), ('parent', W.DWORD), ('priority', W.LONG),
                ('flags', W.DWORD), ('exe', W.WCHAR * 260)]


K.Process32FirstW.argtypes = [W.HANDLE, ctypes.POINTER(Entry)]
K.Process32NextW.argtypes = [W.HANDLE, ctypes.POINTER(Entry)]


def processes():
    snapshot = K.CreateToolhelp32Snapshot(2, 0)
    if snapshot == winipc.INVALID:
        raise ctypes.WinError(ctypes.get_last_error())
    result = []
    try:
        entry = Entry(size=ctypes.sizeof(Entry))
        available = K.Process32FirstW(snapshot, ctypes.byref(entry))
        while available:
            package = None
            process = K.OpenProcess(0x1000, False, entry.pid)
            token = W.HANDLE()
            if process:
                try:
                    if A.OpenProcessToken(process, 8, ctypes.byref(token)):
                        buffer = winipc.token_value(token, 29)
                        if ctypes.c_uint.from_buffer(buffer).value:
                            sid = winipc.token_value(token, 31)
                            package = winipc.sid_text(ctypes.c_void_p.from_buffer(sid))
                except OSError:
                    pass
                finally:
                    if token:
                        K.CloseHandle(token)
                    K.CloseHandle(process)
            result.append({'name': Path(entry.exe).stem.lower(), 'pid': entry.pid,
                           'parent': entry.parent, 'package': package})
            available = K.Process32NextW(snapshot, ctypes.byref(entry))
        return result
    finally:
        K.CloseHandle(snapshot)
