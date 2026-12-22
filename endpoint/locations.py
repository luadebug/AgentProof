"""Where each operating system keeps the endpoint's configuration, and who the employee is.

Helpers import this module beside themselves (python -I omits the script directory from sys.path).
"""
import json
import os
from pathlib import Path
import sys

if sys.platform == 'win32':
    import ctypes
    from ctypes import wintypes

    class _GUID(ctypes.Structure):
        _fields_ = [('Data1', wintypes.DWORD), ('Data2', wintypes.WORD), ('Data3', wintypes.WORD),
                    ('Data4', ctypes.c_ubyte * 8)]

    def _known_folder(text):
        """A known folder from the shell, never from the employee's environment."""
        guid = _GUID()
        ctypes.oledll.ole32.CLSIDFromString(text, ctypes.byref(guid))
        value = ctypes.c_wchar_p()
        ctypes.oledll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(value))
        try:
            return Path(value.value)
        finally:
            ctypes.windll.ole32.CoTaskMemFree(value)

    def _token_sid():
        advapi, kernel = ctypes.WinDLL('advapi32', use_last_error=True), ctypes.WinDLL('kernel32')
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        token = wintypes.HANDLE()
        if not advapi.OpenProcessToken(wintypes.HANDLE(kernel.GetCurrentProcess()), 0x0008, ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            size = wintypes.DWORD()
            advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
            buffer = ctypes.create_string_buffer(size.value)
            if not advapi.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
                raise ctypes.WinError(ctypes.get_last_error())
            text = wintypes.LPWSTR()
            sid = ctypes.c_void_p.from_buffer(buffer).value
            if not advapi.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return text.value
            finally:
                kernel.LocalFree(text)
        finally:
            kernel.CloseHandle(token)

    # The administrator's directory, which holds policy.json, connections.json and approvals. It is in Program Files
    # because every user may create folders and files in ProgramData, so an employee could supply the policy there.
    SYSTEM = _known_folder('{905E63B6-C1BF-494E-B29C-65B732D3D21A}') / 'AgentProof'  # FOLDERID_ProgramFiles
    _ACCOUNT = _token_sid()

    def user_config():
        """The employee's own configuration directory."""
        base = os.environ.get('APPDATA')
        return (Path(base) if base else _known_folder('{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}')) / 'AgentProof'

    def account():
        """The employee recorded in events: the user SID, as the endpoint records it."""
        return _ACCOUNT
else:
    # Root-owned on both: the employee cannot write the administrator's rules.
    SYSTEM = Path('/Library/Application Support/AgentProof' if sys.platform == 'darwin' else '/etc/agentproof')

    def user_config():
        return Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'agentproof'

    def account():
        return os.getuid()


def stores(state):
    """Every directory that may hold sessions: the state directory and the folders store.cpp recorded in it."""
    try:
        chosen = json.loads((state / 'storage.json').read_text(encoding='utf-8'))['folders']
    except FileNotFoundError:
        chosen = []
    return list(dict.fromkeys([state, *map(Path, chosen)]))
