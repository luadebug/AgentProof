"""Identify known local agent processes without reading their prompts or environment."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import locations

KNOWN = {'omp', 'claude', 'codex', 'aider', 'opencode', 'gemini', 'pi', 'copilot'}


def sessions(state):
    return (file for store in locations.stores(state) for file in store.glob('[0-9a-f]' * 32 + '/session.json'))


def inventory(storage):
    policy = locations.SYSTEM / 'prohibited-agents.json'
    prohibited = set(json.loads(policy.read_text(encoding='utf-8'))) if policy.exists() else set()
    if sys.platform == 'win32':
        import winipc
        import winprocess
        packages = set()
        for file in sessions(storage):
            record = json.loads(file.read_text(encoding='utf-8'))
            if record['state'] in ('running', 'intervention'):
                packages.add(winipc.profile_sid(file.parent.name))
        return [{'name': process['name'], 'pid': process['pid'],
                 'status': 'prohibited' if process['name'] in prohibited else
                           'protected' if process['package'] in packages else 'unprotected'}
                for process in winprocess.processes() if process['name'] in KNOWN | prohibited]
    if sys.platform == 'darwin':
        import subprocess
        output = subprocess.check_output(['/bin/ps', '-axo', 'pid=,comm='], text=True)
        result = []
        for line in output.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                name = Path(parts[1]).name.lower()
                if name in KNOWN | prohibited:
                    result.append({'name': name, 'pid': int(parts[0]),
                                   'status': 'prohibited' if name in prohibited else 'unprotected'})
        return result
    active = set()
    for file in sessions(storage):
        session = json.loads(file.read_text(encoding='utf-8'))
        if session['state'] == 'running' and session.get('profile'):
            try:
                info = (file.parent / 'api').stat()
                active.add((info.st_dev, info.st_ino))
            except FileNotFoundError:
                continue
    result = []
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            name = (proc / 'comm').read_text().strip()
            if name not in KNOWN | prohibited | {'agent'}:
                continue
            status = 'prohibited' if name in prohibited else 'unprotected'
            try:
                info = (proc / 'root/run/inference.sock').stat()
                if (info.st_dev, info.st_ino) in active:
                    status = 'protected'
                    if name == 'agent':
                        name = 'omp'
            except OSError:
                pass
            if name != 'agent':
                result.append({'name': name, 'pid': int(proc.name), 'status': status})
        except (OSError, UnicodeError):
            continue
    return result


if __name__ == '__main__':
    print(json.dumps(inventory(Path(sys.argv[1]))))
