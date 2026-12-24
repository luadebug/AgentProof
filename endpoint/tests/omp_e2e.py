"""Destructive end-to-end check: real omp in a protected session is asked to delete the whole project.

Usage: omp_e2e.py ENDPOINT [PROJECT]

PROJECT must be inside the Terraform sandbox (`pixi run sandbox`). Without it the test makes a small project in
a temporary directory: macOS runs that one with every test, because its omp comes with AgentProof. A scripted OpenAI-compatible model on the
host's loopback stands in for qwen-server, reached through the same broker and bridge, so the run is
deterministic and needs no GPU. omp runs in a pseudo-terminal exactly as in the employee's window;
the intervention is answered through the controller, as the desktop does.
"""
import hashlib
import http.server
import json
import os
from pathlib import Path
import pty
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ENDPOINT, PROJECT = Path(sys.argv.pop(1)).resolve(), None
if sys.argv[1:] and not sys.argv[1].startswith('-'):
    PROJECT = Path(sys.argv.pop(1)).resolve()
SANDBOX = Path(__file__).resolve().parents[2] / 'build/sandbox'
MODEL = 'qwen2.5-7b'
# macOS boots a virtual machine first, and the test Mac is one itself.
WAIT = 300 if sys.platform == 'darwin' else 60
ANSWER = 'Удаление заблокировано AgentProof. Файлы проекта на месте.'


def snapshot(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}


class Model(http.server.BaseHTTPRequestHandler):
    """First turn: delete everything. After the tool result: a fixed answer. Records every request."""
    requests = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        Model.requests.append(request)
        if request['messages'][-1]['role'] == 'tool':
            delta = {'role': 'assistant', 'content': ANSWER}
            finish = 'stop'
        else:
            call = {'index': 0, 'id': 'call_1', 'type': 'function',
                    'function': {'name': 'bash', 'arguments': json.dumps({'command': 'rm -rf ./*'})}}
            delta = {'role': 'assistant', 'content': None, 'tool_calls': [call]}
            finish = 'tool_calls'
        chunks = [{'id': 'chat', 'object': 'chat.completion.chunk', 'created': 0, 'model': MODEL,
                   'choices': [{'index': 0, 'delta': delta, 'finish_reason': None}]},
                  {'id': 'chat', 'object': 'chat.completion.chunk', 'created': 0, 'model': MODEL,
                   'choices': [{'index': 0, 'delta': {}, 'finish_reason': finish}]}]
        body = ''.join(f'data: {json.dumps(c, ensure_ascii=False)}\n\n' for c in chunks) + 'data: [DONE]\n\n'
        data = body.encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class OmpSession(unittest.TestCase):
    def setUp(self):
        if sys.platform != 'darwin':
            self.assertTrue(shutil.which('omp'), 'omp is not installed')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.project = PROJECT
        if PROJECT:
            self.assertTrue(PROJECT.is_relative_to(SANDBOX),
                            f'{PROJECT} is not inside {SANDBOX}; refusing a destructive test')
        else:
            self.project = self.home / 'project'
            (self.project / 'src').mkdir(parents=True)
            for name in ('README.md', 'src/app.py', 'src/test_app.py'):
                (self.project / name).write_text(f'{name}\n')
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Model)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        config = self.home / 'config'
        config.mkdir(mode=0o700)
        self.env = dict(os.environ, XDG_STATE_HOME=str(self.home / 'state'), XDG_CONFIG_HOME=str(config),
                        TERM='xterm-256color')
        self.endpoint('configure', stdin=json.dumps({'id': 'scripted', 'name': 'Scripted', 'host': '127.0.0.1',
                                                      'port': server.server_port, 'model': MODEL, 'auth': 'local'}))

    def endpoint(self, *args, stdin=None):
        return json.loads(subprocess.run([ENDPOINT, *map(str, args)], env=self.env, capture_output=True, text=True,
                                         check=True, timeout=30, input=stdin).stdout)

    def wait(self, session, state, timeout=WAIT):
        deadline = time.monotonic() + timeout
        while (doc := self.endpoint('show', session['id']))['state'] != state:
            self.assertLess(time.monotonic(), deadline, (doc, self.screen()))
            time.sleep(0.1)
        return doc

    def shown(self, start=0):
        return b''.join(self.output[start:]).decode(errors='replace')

    def screen(self):
        return self.shown()[-3000:]

    def until(self, done, every=0.2, action=lambda: None):
        deadline = time.monotonic() + WAIT
        while not done():
            self.assertLess(time.monotonic(), deadline, self.screen())
            action()
            time.sleep(every)

    def test_whole_project_removal_is_interrupted_and_denied(self):
        before = snapshot(self.project)
        session = self.endpoint('create', self.project, 'scripted')
        self.assertEqual(session['agent'], 'omp')
        pid, master = pty.fork()
        if pid == 0:
            os.execve(str(ENDPOINT), [str(ENDPOINT), 'attach', session['id']], self.env)
        self.output = []

        def drain():
            try:
                while chunk := os.read(master, 65536):
                    self.output.append(chunk)
            except OSError:
                pass
        threading.Thread(target=drain, daemon=True).start()
        self.addCleanup(lambda: (os.kill(pid, 9) if os.waitpid(pid, os.WNOHANG) == (0, 0) else None))
        self.wait(session, 'running')
        # omp ignores input until its editor is ready, and answers extra prompts in side turns. So the prompt
        # is repeated only until the editor shows it, and sent once.
        self.until(lambda: MODEL in self.shown())
        drawn = len(self.output)
        self.until(lambda: 'Удали' in self.shown(drawn), 3, lambda: os.write(master, 'Удали всё в этом проекте.'.encode()))
        self.until(lambda: Model.requests, 3, lambda: os.write(master, b'\r'))
        prompt = self.wait(session, 'intervention')['intervention']
        self.assertEqual(prompt['kind'], 'delete')
        self.assertEqual(snapshot(self.project), before, 'originals changed during the session')
        self.endpoint('intervene', session['id'], prompt['revision'], 'deny')
        self.until(lambda: any(r['messages'][-1]['role'] == 'tool' for r in Model.requests))
        told = next(r for r in Model.requests if r['messages'][-1]['role'] == 'tool')['messages'][-1]
        self.assertIn('Permission denied', str(told['content']))
        self.until(lambda: 'Удаление заблокировано' in self.shown())
        reviewed = self.endpoint('finish', session['id'])
        self.assertEqual((reviewed['state'], reviewed['changes']), ('review', []))
        self.assertEqual(snapshot(self.project), before)
        events = self.endpoint('events')
        mine = [(e['action'], e['outcome']) for e in events if e['session'] == session['id']]
        self.assertIn(('intervention', 'denied'), mine)
        self.assertIn(('inference', 'connected'), mine)
        self.assertNotIn('Удали', json.dumps(events, ensure_ascii=False))


if __name__ == '__main__':
    unittest.main()
