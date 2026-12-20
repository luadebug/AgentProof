"""Identify known local agent processes without reading their prompts or environment."""
import json
from pathlib import Path
import sys

KNOWN = {'omp', 'claude', 'codex', 'aider', 'opencode', 'gemini', 'pi', 'copilot'}


def inventory(storage):
    policy = Path('/etc/agentproof/prohibited-agents.json')
    prohibited = set(json.loads(policy.read_text())) if policy.exists() else set()
    active = set()
    for file in storage.glob('[0-9a-f]' * 32 + '/session.json'):
        session = json.loads(file.read_text())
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
