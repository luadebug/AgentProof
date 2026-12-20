"""Start the agent inside the protected sandbox. No host keys, plugins or user configuration."""
import json
import os
from pathlib import Path
import select
import signal
import subprocess


def bridge():
    """Expose the inference socket as 127.0.0.1:18471 inside the private network namespace."""
    process = subprocess.Popen(['/usr/bin/python3', '-I', '/bridge.py'], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE)
    if not select.select([process.stdout], [], [], 5)[0] or process.stdout.read(1) != b'B':
        raise SystemExit('Private inference bridge did not start')
    process.stdout.close()


def configure(agent, model):
    agent.mkdir(mode=0o700, exist_ok=True)
    (agent / 'config.yml').write_text(json.dumps({
        'models': {'offline': True}, 'personality': 'none', 'retry': {'enabled': False, 'modelFallback': False},
        'startup': {'quiet': True, 'setupWizard': False}, 'async': {'widgets': False}, 'tui': {'motion': 'reduced'},
    }))
    (agent / 'models.yml').write_text(json.dumps({'providers': {'protected': {
        'api': 'openai-completions', 'type': 'llama.cpp', 'baseUrl': 'http://127.0.0.1:18471/v1', 'apiKey': 'none',
        'models': [{'id': model, 'name': model, 'reasoning': False, 'input': ['text'],
                    'contextWindow': 4096, 'maxTokens': 256, 'cost': dict.fromkeys(
                        ('input', 'output', 'cacheRead', 'cacheWrite'), 0)}],
    }}}))


def main():
    # Python ignores these, and an ignored disposition survives exec: restore what the agent expects.
    for number in (signal.SIGPIPE, signal.SIGXFSZ):
        signal.signal(number, signal.SIG_DFL)
    launch = json.loads(Path('/launch.json').read_text())
    if Path('/run/inference.sock').exists():
        bridge()
    if launch['command'] is not None:
        os.execv('/agent', ['/agent', *launch['command']])
    # The agent directory lives in the session's private home, so conversations survive a pause.
    agent = Path('/home/agent/omp')
    configure(agent, launch['model'])
    os.environ.update(PI_CODING_AGENT_DIR=str(agent), OMP_SKIP_SETUP='1')
    args = ['/agent', '--no-title', '--model', 'protected/' + launch['model'], '--tools', 'bash',
            '--no-skills', '--no-rules', '--no-context-files', '--no-extensions', '--thinking', 'off',
            '--system-prompt', '/system.md']
    if os.environ.get('AGENTPROOF_RESUME') == '1':
        args.append('--continue')
    os.execv('/agent', args)


if __name__ == '__main__':
    main()
