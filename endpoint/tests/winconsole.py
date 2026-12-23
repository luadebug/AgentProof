"""Run a command in this process's console the way an employee does: read the screen, resize the window, type.

usage: winconsole.py RESULT COMMAND... (started with CREATE_NEW_CONSOLE)
"""
import ctypes
from ctypes import wintypes as wt
import json
from pathlib import Path
import subprocess
import sys
import time

kernel = ctypes.WinDLL('kernel32', use_last_error=True)


class Info(ctypes.Structure):
    _fields_ = [('size', wt._COORD), ('cursor', wt._COORD), ('attributes', wt.WORD), ('window', wt.SMALL_RECT),
                ('largest', wt._COORD)]


class Key(ctypes.Structure):
    _fields_ = [('type', wt.WORD), ('down', wt.BOOL), ('repeat', wt.WORD), ('code', wt.WORD), ('scan', wt.WORD),
                ('char', wt.WCHAR), ('control', wt.DWORD)]


kernel.CreateFileW.restype = wt.HANDLE
kernel.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
kernel.GetConsoleScreenBufferInfo.argtypes = [wt.HANDLE, ctypes.POINTER(Info)]
kernel.SetConsoleWindowInfo.argtypes = [wt.HANDLE, wt.BOOL, ctypes.POINTER(wt.SMALL_RECT)]
kernel.ReadConsoleOutputCharacterW.argtypes = [wt.HANDLE, wt.LPWSTR, wt.DWORD, wt._COORD, ctypes.POINTER(wt.DWORD)]
kernel.WriteConsoleInputW.argtypes = [wt.HANDLE, ctypes.POINTER(Key), wt.DWORD, ctypes.POINTER(wt.DWORD)]
kernel.SetConsoleTitleW.argtypes = [wt.LPCWSTR]
kernel.GetConsoleTitleW.argtypes = [wt.LPWSTR, wt.DWORD]


def check(ok):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())


def console(name):
    handle = kernel.CreateFileW(name, 0xC0000000, 3, None, 3, 0, None)
    check(handle != wt.HANDLE(-1).value)
    return handle


OUTPUT, INPUT = console('CONOUT$'), console('CONIN$')


def info():
    result = Info()
    check(kernel.GetConsoleScreenBufferInfo(OUTPUT, ctypes.byref(result)))
    return result


def screen():
    now, count = info(), wt.DWORD()
    text = ctypes.create_unicode_buffer(now.size.X + 1)
    lines = []
    for y in range(now.cursor.Y + 1):
        check(kernel.ReadConsoleOutputCharacterW(OUTPUT, text, now.size.X, wt._COORD(0, y), ctypes.byref(count)))
        lines.append(text.value.rstrip())
    return '\n'.join(lines)


def wait(process, text):
    deadline = time.monotonic() + 40
    while text not in screen():
        if process.poll() is not None or time.monotonic() > deadline:
            return False
        time.sleep(0.1)
    return True


def type_text(text):
    for char in text:
        for down in (True, False):
            key = Key(1, down, 1, 13 if char == '\r' else 0, 0, char, 0)
            check(kernel.WriteConsoleInputW(INPUT, ctypes.byref(key), 1, ctypes.byref(wt.DWORD())))


def main():
    check(kernel.SetConsoleTitleW('employee'))
    process = subprocess.Popen(sys.argv[2:])
    if wait(process, 'ready'):
        window = info().window
        window.Right = window.Left + 69
        check(kernel.SetConsoleWindowInfo(OUTPUT, True, ctypes.byref(window)))
        if wait(process, 'resized'):
            type_text('hello\r')
            wait(process, 'typed')
    if process.poll() is None:
        try:
            process.wait(30)
        except subprocess.TimeoutExpired:
            process.kill()
    title = ctypes.create_unicode_buffer(256)
    kernel.GetConsoleTitleW(title, 256)
    Path(sys.argv[1]).write_text(json.dumps({'screen': screen(), 'title': title.value}), 'utf-8')


main()
