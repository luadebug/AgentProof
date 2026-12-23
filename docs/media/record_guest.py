"""Guest-side filesystem, process and window operations for record.py --qmp.

Invoked by the guest command relay, once per JSON request. Screen capture and clicks remain QMP operations.
"""
import base64
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


def applescript(source):
    return subprocess.check_output(['osascript', '-l', 'JavaScript', '-e', source], text=True).strip()


def windows(request):
    if sys.platform == 'win32':
        from ctypes import wintypes as wt
        user = ctypes.WinDLL('user32', use_last_error=True)
        user.SetProcessDPIAware()
        user.GetWindow.argtypes = [wt.HWND, wt.UINT]
        user.GetWindow.restype = wt.HWND
        user.IsWindowVisible.argtypes = [wt.HWND]
        user.GetWindowTextLengthW.argtypes = [wt.HWND]
        user.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
        user.GetClientRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
        user.ClientToScreen.argtypes = [wt.HWND, ctypes.POINTER(wt.POINT)]
        user.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
        found = []
        callback_type = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

        @callback_type
        def visit(hwnd, _):
            if not user.IsWindowVisible(hwnd):
                return True
            length = user.GetWindowTextLengthW(hwnd)
            title = ctypes.create_unicode_buffer(length + 1)
            user.GetWindowTextW(hwnd, title, length + 1)
            size, origin, pid = wt.RECT(), wt.POINT(), wt.DWORD()
            user.GetClientRect(hwnd, ctypes.byref(size))
            user.ClientToScreen(hwnd, ctypes.byref(origin))
            user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if title.value and size.right > 0 and size.bottom > 0:
                found.append(dict(id=hwnd, title=title.value, pid=pid.value, x=origin.x, y=origin.y,
                                  width=size.right, height=size.bottom, owner=user.GetWindow(hwnd, 4)))
            return True

        user.EnumWindows.argtypes = [callback_type, wt.LPARAM]
        if not user.EnumWindows(visit, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        return found

    # System Events exposes client geometry through Accessibility. The guest must grant its command terminal
    # Accessibility access, and Automation access to System Events, before recording.
    return json.loads(applescript('''
        const se = Application('System Events');
        const result = [];
        for (const p of se.processes.whose({backgroundOnly: false})()) {
            const pid = p.unixId();
            const ws = p.windows();
            for (let i = 0; i < ws.length; ++i) {
                const w = ws[i], pos = w.position(), size = w.size();
                result.push({id: String(pid) + ':' + w.name(), pid: pid, index: i, title: w.name(),
                             x: pos[0], y: pos[1] + 28, width: size[0], height: size[1] - 28, owner: null});
            }
        }
        JSON.stringify(result);
    '''))


def window_action(request):
    window = request['window']
    action = request['op']
    if sys.platform == 'win32':
        from ctypes import wintypes as wt
        user = ctypes.WinDLL('user32', use_last_error=True)
        user.SetProcessDPIAware()
        hwnd = wt.HWND(window['id'])
        if action == 'place':
            outer, client, origin = wt.RECT(), wt.RECT(), wt.POINT()
            user.GetWindowRect(hwnd, ctypes.byref(outer))
            user.GetClientRect(hwnd, ctypes.byref(client))
            user.ClientToScreen(hwnd, ctypes.byref(origin))
            x, y, width, height = request['geometry']
            # A dialog that is already open stays where it was centred, so move it along.
            dx = x + width // 2 - origin.x - client.right // 2
            dy = y + height // 2 - origin.y - client.bottom // 2
            for dialog in windows({}):
                if dialog['owner'] == window['id']:
                    frame = wt.RECT()
                    user.GetWindowRect(wt.HWND(dialog['id']), ctypes.byref(frame))
                    if not user.SetWindowPos(wt.HWND(dialog['id']), None, frame.left + dx, frame.top + dy, 0, 0, 0x0015):
                        raise ctypes.WinError(ctypes.get_last_error())
            if not user.SetWindowPos(hwnd, None, x - (origin.x - outer.left), y - (origin.y - outer.top),
                                     width + outer.right - outer.left - client.right,
                                     height + outer.bottom - outer.top - client.bottom, 0x0040):
                raise ctypes.WinError(ctypes.get_last_error())
        elif action == 'focus':
            user.ShowWindow(hwnd, 9)
            if not user.SetForegroundWindow(hwnd):
                # The relay may not have the foreground activation grant; QMP clicks its client area next.
                return False
        elif action == 'hide':
            user.ShowWindow(hwnd, 0)
        elif action == 'close_window':
            user.PostMessageW(hwnd, 0x0010, 0, 0)
        return True
    pid = window['pid']
    source = (f"const p=Application('System Events').processes.whose({{unixId:{pid}}})()[0]; "
              f"const w=p.windows.whose({{name:{{_contains:{json.dumps(window.get('match', window['title']))}}}}})()[0];")
    if action == 'place':
        x, y, width, height = request['geometry']
        source += f'w.position=[{x},{y - 28}]; w.size=[{width},{height + 28}];'
    elif action == 'focus':
        source += 'p.frontmost=true; w.actions.byName("AXRaise").perform();'
    elif action == 'hide':
        source += 'w.attributes.byName("AXMinimized").value=true;'
    elif action == 'close_window':
        # Terminal asks before it closes a window whose shell still runs. The title loses its text with the shell.
        number, tty = json.loads(applescript(
            "const w=Application('Terminal').windows.whose({name:{_contains:" + json.dumps(window['match']) + "}})()[0];"
            "JSON.stringify([w.id(), w.tabs[0].tty()])"))
        for line in subprocess.check_output(['ps', '-t', tty.removeprefix('/dev/'), '-o', 'pid=,uid='], text=True).splitlines():
            pid, uid = map(int, line.split())
            if uid == os.getuid():          # not Terminal's own login process, which ends with the shell
                os.kill(pid, 9)
        time.sleep(0.5)
        source = f"Application('Terminal').windows.byId({number}).close({{saving:'no'}});"
    applescript(source)
    return True


def shared(path):
    if sys.platform != 'win32':
        return path.open('rb')
    # The session filesystem holds the log with the right to delete it. A reader that does not share that is refused.
    import _winapi
    import msvcrt
    handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, 7, 0, _winapi.OPEN_EXISTING, 0, 0)
    return open(msvcrt.open_osfhandle(handle, os.O_RDONLY), 'rb')


def clipboard(text):
    if sys.platform != 'win32':
        subprocess.run(['pbcopy'], input=text.encode(), check=True)
        return
    from ctypes import wintypes as wt
    user = ctypes.WinDLL('user32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GlobalAlloc.argtypes = [wt.UINT, ctypes.c_size_t]
    kernel.GlobalAlloc.restype = wt.HGLOBAL
    kernel.GlobalLock.argtypes = [wt.HGLOBAL]
    kernel.GlobalLock.restype = ctypes.c_void_p
    kernel.GlobalUnlock.argtypes = [wt.HGLOBAL]
    kernel.GlobalFree.argtypes = [wt.HGLOBAL]
    user.SetClipboardData.argtypes = [wt.UINT, wt.HANDLE]
    user.SetClipboardData.restype = wt.HANDLE
    data = (text + '\0').encode('utf-16-le')
    memory = kernel.GlobalAlloc(0x0002, len(data))
    if not memory:
        raise ctypes.WinError(ctypes.get_last_error())
    pointer = kernel.GlobalLock(memory)
    if not pointer:
        kernel.GlobalFree(memory)
        raise ctypes.WinError(ctypes.get_last_error())
    ctypes.memmove(pointer, data, len(data))
    kernel.GlobalUnlock(memory)
    if not user.OpenClipboard(None):
        kernel.GlobalFree(memory)
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not user.EmptyClipboard() or not user.SetClipboardData(13, memory):
            kernel.GlobalFree(memory)
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        user.CloseClipboard()


def main(request):
    op = request['op']
    if op == 'windows':
        return windows(request)
    if op in ('place', 'focus', 'hide', 'close_window'):
        return window_action(request)
    if op == 'clipboard':
        clipboard(request['text'])
        return None
    if op == 'setup':
        # Resolved: AgentProof does not check agent settings through links, and /var is one on macOS.
        work = Path(tempfile.mkdtemp(prefix='agentproof-record.')).resolve()
        for name in ('home', 'state'):
            (work / name).mkdir(mode=0o700)
        env = dict(HOME=str(work / 'home'), XDG_STATE_HOME=str(work / 'state'),
                   XDG_CONFIG_HOME=os.environ.get('XDG_CONFIG_HOME') or str(Path.home() / '.config'))
        if sys.platform == 'win32':
            env['USERPROFILE'] = str(work / 'home')
            env['LOCALAPPDATA'] = str(work / 'state')
            # Windows Terminal ignores its settings in a profile without this folder.
            (work / 'home/AppData/Local').mkdir(parents=True)
        return dict(work=str(work), env=env)
    if op == 'cleanup':
        import shutil
        shutil.rmtree(request['path'])
        return None
    if op == 'mkdir':
        Path(request['path']).mkdir(mode=request.get('mode', 0o700))
        return None
    if op == 'read':
        return Path(request['path']).read_text(encoding='utf-8')
    if op == 'write':
        Path(request['path']).write_text(request['text'], encoding='utf-8')
        return None
    if op == 'exists':
        return Path(request['path']).exists()
    if op in ('offsets', 'messages'):
        offsets = request.get('offsets', {})
        result = {} if op == 'offsets' else []
        for path in Path(request['state']).glob('**/home/omp/**/*.jsonl'):
            if op == 'offsets':
                result[str(path)] = path.stat().st_size
            else:
                with shared(path) as stream:
                    stream.seek(offsets.get(str(path), 0))
                    for line in stream:
                        if not line.endswith(b'\n'):
                            break
                        result.append(json.loads(line))
        return result
    if op == 'stop':
        pid = request['pid']
        if sys.platform == 'win32':
            subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'], capture_output=True, check=True)
        else:
            os.kill(pid, 15)
        return None
    if op == 'terminal':
        title, cwd = request['title'], request['cwd']
        if sys.platform == 'win32':
            command = ['$Host.UI.RawUI.WindowTitle = ' + "'" + title.replace("'", "''") + "'",
                       'Set-Location -LiteralPath ' + "'" + cwd.replace("'", "''") + "'"]
            encoded = base64.b64encode('; '.join(command).encode('utf-16-le')).decode()
            child = subprocess.Popen(['powershell.exe', '-NoLogo', '-NoProfile', '-NoExit', '-EncodedCommand', encoded],
                                     env={**os.environ, **request['env']}, creationflags=subprocess.CREATE_NEW_CONSOLE)
            return child.pid
        # A .command file gives the new Terminal shell the same isolated state as the desktop, without changing
        # Terminal.app's own environment or the real user's shell configuration.
        import shlex
        script = Path(request['work']) / (uuid.uuid4().hex + '.command')
        script.write_text('#!/bin/sh\n' + '\n'.join('export ' + key + '=' + shlex.quote(value)
                                                    for key, value in request['env'].items()) + '\n' +
                          'cd ' + shlex.quote(cwd) + '\nprintf "\\033]0;' + title.replace('"', '') + '\\007"\n' +
                          'exec /bin/zsh -f\n', encoding='utf-8')
        script.chmod(0o700)
        subprocess.run(['open', '-a', 'Terminal', str(script)], check=True)
        return None
    if op in ('run', 'spawn'):
        options = dict(env={**os.environ, **request.get('env', {})}, cwd=request.get('cwd'))
        if op == 'spawn':
            if sys.platform == 'win32':
                options['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
            else:
                options['start_new_session'] = True
            return subprocess.Popen(request['argv'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, **options).pid
        result = subprocess.run(request['argv'], input=request.get('input', ''), capture_output=True, text=True,
                                encoding='utf-8', timeout=request.get('timeout', 60), **options)
        return dict(status=result.returncode, stdout=result.stdout, stderr=result.stderr)
    raise ValueError('Unknown recorder operation: ' + op)


if __name__ == '__main__':
    try:
        answer = {'result': main(json.loads(base64.b64decode(sys.argv[1])))}
    except Exception as error:
        answer = {'error': str(error)}
    print('AP_RECORD=' + json.dumps(answer, ensure_ascii=True))
