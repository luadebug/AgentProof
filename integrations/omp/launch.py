"""Start the agent inside the protected sandbox. No host keys, plugins or user configuration."""
import json
import os
from pathlib import Path
import select
import secrets
import signal
import subprocess
import sys

# Tokens the server gives a conversation and one answer. The office server is the small one (qwen-server/guard.py).
LIMITS = {'qwen2.5-7b': (4096, 256)}
DEFAULT_LIMITS = 32768, 2048


def bridge(path=None, listener=None):
    """Use the private Linux netns, or a random authenticated loopback port on other hosts."""
    token = secrets.token_hex(32) if path is not None else 'none'
    args = [sys.executable, '-I', str(Path(__file__).with_name('bridge.py')), str(path), '0', token] if path else [
        '/usr/bin/python3', '-I', '/bridge.py']
    if listener is not None:
        args.append(str(listener))
    options = {} if sys.platform == 'win32' else {'pass_fds': (listener,) if listener is not None else ()}
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, **options)
    if listener is not None:
        os.close(listener)
    if sys.platform == 'win32':
        import queue
        import threading
        ready = queue.Queue(maxsize=1)
        threading.Thread(target=lambda: ready.put(process.stdout.readline()), daemon=True).start()
        try:
            line = ready.get(timeout=5)
        except queue.Empty:
            process.kill()
            process.wait()
            raise SystemExit('Private inference bridge did not start') from None
        if not line.startswith(b'B'):
            raise SystemExit('Private inference bridge did not start')
        port = int(line[1:])
    else:
        if not select.select([process.stdout], [], [], 5)[0] or process.stdout.read(1) != b'B':
            raise SystemExit('Private inference bridge did not start')
        port = int(process.stdout.readline()) if path else 18471
    process.stdout.close()
    return f'http://127.0.0.1:{port}/v1', token


def configure(agent, model, url='http://127.0.0.1:18471/v1', token='none'):
    agent.mkdir(mode=0o700, exist_ok=True)
    context, answer = LIMITS.get(model, DEFAULT_LIMITS)
    (agent / 'config.yml').write_text(json.dumps({
        'models': {'offline': True}, 'personality': 'none', 'retry': {'enabled': False, 'modelFallback': False},
        'startup': {'quiet': True, 'setupWizard': False}, 'async': {'widgets': False}, 'tui': {'motion': 'reduced'},
        # MCP tools go to the model as definitions, where the broker checks them, not as text of the system prompt.
        'tools': {'commands': False}, 'dev': {'autoqa': False},
        # A guess of the next question costs a whole answer of a local model.
        'composer': {'predictions': False},
    }))
    (agent / 'models.yml').write_text(json.dumps({'providers': {'protected': {
        'api': 'openai-completions', 'type': 'llama.cpp', 'baseUrl': url, 'apiKey': token,
        'models': [{'id': model, 'name': model, 'reasoning': False, 'input': ['text'],
                    'contextWindow': context, 'maxTokens': answer, 'cost': dict.fromkeys(
                        ('input', 'output', 'cacheRead', 'cacheWrite'), 0)}],
    }}}))


def main():
    # Python ignores these, and an ignored disposition survives exec: restore what the agent expects.
    if sys.platform != 'win32':
        for number in (signal.SIGPIPE, signal.SIGXFSZ):
            signal.signal(number, signal.SIG_DFL)
    native = len(sys.argv) in (3, 4)
    directory = Path(sys.argv[1]) if native else Path('/')
    executable = sys.argv[2] if native else '/agent'
    launch = json.loads((directory / 'launch.json').read_text(encoding='utf-8'))
    socket = directory / 'api' if native else Path('/run/inference.sock')
    url, token = 'http://127.0.0.1:18471/v1', 'none'
    if socket.exists():
        url, token = bridge(socket if native else None, int(sys.argv[3]) if len(sys.argv) == 4 else None)
    if native:
        os.environ.update(AGENTPROOF_INFERENCE_URL=url, AGENTPROOF_INFERENCE_TOKEN=token)
    if launch['command'] is not None:
        replace(executable, [executable, *launch['command']])
    # The agent directory lives in the session's private home, so conversations survive a pause.
    agent = Path.home() / 'omp' if native else Path('/home/agent/omp')
    configure(agent, launch['model'], url, token)
    os.environ.update(PI_CODING_AGENT_DIR=str(agent), OMP_SKIP_SETUP='1')
    args = [executable, '--no-title', '--model', 'protected/' + launch['model'], '--tools', 'bash',
            '--no-skills', '--no-rules', '--no-context-files', '--no-extensions', '--thinking', 'off',
            '--system-prompt', str(Path(__file__).with_name('system.md')) if native else '/system.md']
    if sys.platform == 'win32':
        # omp files conversations by folder, and the project's drive letter may differ after a pause.
        args += ['--session-dir', str(agent / 'conversation')]
    if os.environ.get('AGENTPROOF_RESUME') == '1':
        args.append('--continue')
    replace(executable, args)


def replace(executable, args):
    if sys.platform == 'win32':
        # Windows os.execv neither quotes arguments nor keeps the agent's exit status as the launcher's.
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # The agent handles Ctrl+C; the launcher only waits.
        sys.exit(subprocess.call(args, executable=executable))
    os.execv(executable, args)


if __name__ == '__main__':
    main()
