"""Deterministic tests for the inference broker and the in-sandbox bridge.

Run from the repository root: python3 -I endpoint/tests/broker.py -v
A local fake OpenAI server stands in for the inference server: plain HTTP on 127.0.0.1 for `local`
profiles and HTTPS with a temporary CA (made with the `openssl` CLI) for `cloudflare` and `bearer`.
The broker runs as a subprocess with its config paths pointed at a temporary directory.
"""
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ENDPOINT = Path(__file__).resolve().parents[1]
MODEL = 'qwen2.5-7b'
HOST = 'qwen.test'
CLIENT_ID = 'a1b2c3d4e5f6.access'
CLIENT_SECRET = '0123456789abcdef0123456789abcdef'
TOKEN = 'Zq9-test-bearer-token-value'
RUNNER = '''
import json, socket, sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
import broker
o = json.loads(sys.argv[2])
broker.USER = Path(o['user'])
broker.SYSTEM = Path(o['system'])
broker.ADMIN_UID = o['admin']
for key, value in o['constants'].items():
    setattr(broker, key, value)
real = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: real('127.0.0.1' if host == o['host'] else host, *a, **k)
sys.exit(broker.run(sys.argv[3:]))
'''


class Upstream(http.server.BaseHTTPRequestHandler):
    """Fake OpenAI server. `mode` selects the answer; every request is recorded."""
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def record(self, body=None):
        self.server.log.append({'method': self.command, 'path': self.path,
                                'headers': {k.lower(): v for k, v in self.headers.items()}, 'body': body})

    def reply(self, status, kind, data):
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.record()
        if self.server.mode == 'unauthorized':
            return self.reply(401, 'application/json', b'{"error":"denied"}')
        self.reply(200, 'application/json', json.dumps(
            {'object': 'list', 'data': [{'id': MODEL, 'object': 'model'}, {'id': 'other', 'object': 'model'}]}).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.record(body)
        mode = self.server.mode
        if mode == 'unauthorized':
            return self.reply(401, 'application/json', b'{"error":"denied"}')
        if mode == 'redirect':
            self.send_response(302)
            self.send_header('Location', 'https://login.example/')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if mode == 'slow':
            time.sleep(3)
        chunk = {'id': 'c', 'object': 'chat.completion.chunk', 'created': 1, 'model': MODEL,
                 'choices': [{'index': 0, 'delta': {'content': 'x' * (5000 if mode == 'large' else 2)},
                              'finish_reason': None}]}
        if not body.get('stream'):
            return self.reply(200, 'application/json', json.dumps(
                {'id': 'c', 'object': 'chat.completion', 'created': 1, 'model': MODEL,
                 'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': 'hi'},
                              'finish_reason': 'stop'}]}).encode())
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(b': heartbeat\n\n')
        self.wfile.flush()
        for _ in range(3):
            self.wfile.write(b'data: ' + json.dumps(chunk).encode() + b'\n\n')
            self.wfile.flush()
        self.wfile.write(b'data: [DONE]\n\n')


def start_upstream(context=None):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    server.daemon_threads = True
    server.log = []
    server.mode = 'ok'
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def make_ca(root):
    openssl = shutil.which('openssl', path='/usr/bin:/bin') or shutil.which('openssl')
    if not openssl:
        return None

    def run(*args):
        subprocess.run([openssl, *args], cwd=root, check=True, capture_output=True)
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2',
        '-subj', '/CN=AgentProof Test CA', '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    run('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-subj', '/CN=' + HOST)
    (root / 'ext.cnf').write_text(f'subjectAltName=DNS:{HOST},IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n'
                                  'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'
                                  'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
    run('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial',
        '-out', 'server.pem', '-days', '2', '-extfile', 'ext.cnf')
    return root / 'ca.pem'


def exchange(connect, raw, timeout=15):
    with connect() as sock:
        sock.settimeout(timeout)
        try:
            sock.sendall(raw)
        except BrokenPipeError:
            pass  # the broker answered and closed before reading an oversized body
        data = b''
        while chunk := sock.recv(65536):
            data += chunk
    head, _, body = data.partition(b'\r\n\r\n')
    lines = head.decode().split('\r\n')
    headers = dict((k.lower(), v.strip()) for k, v in (line.split(':', 1) for line in lines[1:]))
    return int(lines[0].split()[1]), headers, body


def post(obj, extra=b'', path=b'/v1/chat/completions'):
    body = json.dumps(obj).encode()
    return (b'POST ' + path + b' HTTP/1.1\r\nHost: 127.0.0.1:18471\r\nContent-Type: application/json\r\n'
            b'Content-Length: ' + str(len(body)).encode() + b'\r\n' + extra + b'\r\n' + body)


GET_MODELS = b'GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:18471\r\n\r\n'


def chat(text='hello', stream=True, **extra):
    return {'model': MODEL, 'messages': [{'role': 'system', 'content': 'sys'},
                                         {'role': 'user', 'content': [{'type': 'text', 'text': text}]}],
            'stream': stream, **({'stream_options': {'include_usage': True}} if stream else {}), **extra}


class BrokerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = Path(tempfile.mkdtemp(prefix='agentproof-pki-'))
        cls.ca = make_ca(cls.pki)
        cls.plain = start_upstream()
        cls.tls = None
        if cls.ca:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cls.pki / 'server.pem', cls.pki / 'server.key')
            cls.tls = start_upstream(context)

    @classmethod
    def tearDownClass(cls):
        for server in (cls.plain, cls.tls):
            if server:
                server.shutdown()
                server.server_close()
        shutil.rmtree(cls.pki)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='agentproof-broker-'))
        self.user = self.root / 'config' / 'agentproof'
        self.system = self.root / 'etc' / 'agentproof' / 'connections.json'
        self.run_dir = self.root / 'run'
        self.run_dir.mkdir(mode=0o700)
        self.admin = 0
        self.constants = {}
        self.processes = []
        for server in (self.plain, self.tls):
            if server:
                server.log.clear()
                server.mode = 'ok'

    def tearDown(self):
        for process in self.processes:
            process.kill()
            process.wait()
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream:
                    stream.close()
        shutil.rmtree(self.root)

    def require_tls(self):
        if not self.tls:
            self.skipTest('openssl CLI not available; HTTPS path not tested')

    def command(self, trust=True):
        options = {'user': str(self.user), 'system': str(self.system), 'admin': self.admin,
                   'constants': self.constants, 'host': HOST}
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.root)}
        if trust and self.ca:
            env['SSL_CERT_FILE'] = str(self.ca)
        return [sys.executable, '-I', '-c', RUNNER, str(ENDPOINT), json.dumps(options)], env

    def cli(self, *args, stdin=None, trust=True):
        argv, env = self.command(trust)
        result = subprocess.run([*argv, *args], input=json.dumps(stdin).encode() if stdin is not None else b'',
                                capture_output=True, env=env, timeout=60)
        self.assertEqual(result.stderr, b'')
        return result.returncode, json.loads(result.stdout), result.stdout.decode()

    def ok(self, *args, **kwargs):
        code, out, _ = self.cli(*args, **kwargs)
        self.assertEqual(code, 0, out)
        return out

    def fails(self, *args, **kwargs):
        code, out, text = self.cli(*args, **kwargs)
        self.assertEqual(code, 1)
        self.assertEqual(out.keys(), {'error'})
        for secret in (CLIENT_SECRET, TOKEN):
            self.assertNotIn(secret, text)
        return out['error']

    def local(self, pid='lab'):
        return {'id': pid, 'name': 'Lab', 'host': '127.0.0.1', 'port': self.plain.server_port,
                'model': MODEL, 'auth': 'local'}

    def cloudflare(self, pid='office'):
        return {'id': pid, 'name': 'Office', 'host': HOST, 'port': self.tls.server_port if self.tls else 443,
                'model': MODEL, 'auth': 'cloudflare'}

    def bearer(self, pid='lan'):
        return {'id': pid, 'name': 'LAN', 'host': '127.0.0.1', 'port': self.tls.server_port if self.tls else 443,
                'model': MODEL, 'auth': 'bearer'}

    def manage(self, profiles, mode=0o644):
        self.admin = os.getuid()
        self.system.parent.mkdir(parents=True)
        self.system.parent.chmod(0o755)
        self.system.write_text(json.dumps({'profiles': profiles}))
        self.system.chmod(mode)

    def serve(self, profile_id):
        path = self.run_dir / 'inference.sock'
        argv, env = self.command()
        process = subprocess.Popen([*argv, 'serve', profile_id, str(path)], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.processes.append(process)
        self.assertEqual(process.stdout.readline(), b'{"ready":true}\n')
        return path

    def unix(self, path):
        def connect():
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(str(path))
            return sock
        return connect

    # Configuration

    def test_user_profiles_and_secret_files(self):
        self.require_tls()
        entry = self.cloudflare() | {'clientId': CLIENT_ID, 'clientSecret': CLIENT_SECRET}
        self.assertEqual(self.ok('configure', stdin=entry), {'id': 'office'})
        self.assertEqual(stat.S_IMODE(self.user.stat().st_mode), 0o700)
        for name in ('connections.json', 'office.credentials.json'):
            self.assertEqual(stat.S_IMODE((self.user / name).stat().st_mode), 0o600)
        saved = json.loads((self.user / 'office.credentials.json').read_text())
        self.assertEqual(saved, {'host': HOST, 'port': self.tls.server_port, 'auth': 'cloudflare',
                                 'clientId': CLIENT_ID, 'clientSecret': CLIENT_SECRET})
        self.assertNotIn(CLIENT_SECRET, (self.user / 'connections.json').read_text())
        code, out, text = self.cli('connections')
        self.assertEqual((code, out), (0, {'managed': False, 'profiles': [self.cloudflare()]}))
        self.assertNotIn(CLIENT_SECRET, text)
        # Renaming keeps the saved secret; empty fields mean "unchanged".
        renamed = self.cloudflare() | {'name': 'Office 2'}
        self.ok('configure', stdin=renamed | {'clientId': '', 'clientSecret': ''})
        self.assertEqual(self.ok('probe', 'office'), {'models': [MODEL, 'other']})
        # A new address never reuses credentials saved for the old one.
        moved = self.cloudflare() | {'host': 'other.example'}
        self.assertIn('нового адреса', self.fails('configure', stdin=moved))
        # Switching to local removes the stored secret.
        self.ok('configure', stdin=self.local('office'))
        self.assertFalse((self.user / 'office.credentials.json').exists())

    def test_profile_validation(self):
        bad = [
            self.local() | {'host': '10.0.0.5'},                     # plain HTTP only on 127.0.0.1
            self.cloudflare() | {'host': '192.0.2.1'},               # Access needs a hostname
            self.cloudflare() | {'host': 'https://qwen.test/v1'},    # no scheme or path
            self.bearer() | {'host': '0.0.0.0'},
            self.local() | {'port': '8080'},
            self.local() | {'extra': 'x'},
            self.local() | {'model': 'bad model'},
            self.bearer() | {'token': 'has space'},
        ]
        for entry in bad:
            with self.subTest(entry=entry):
                self.fails('configure', stdin=entry)
        self.fails('configure', stdin=self.bearer())  # missing credential
        self.assertFalse((self.user / 'connections.json').exists())

    def test_user_config_permissions_enforced(self):
        self.ok('configure', stdin=self.local())
        (self.user / 'connections.json').chmod(0o644)
        self.fails('connections')
        (self.user / 'connections.json').chmod(0o600)
        self.user.chmod(0o755)
        self.fails('connections')

    def test_managed_allowlist_is_mandatory(self):
        self.require_tls()
        self.ok('configure', stdin=self.local('mine'))
        self.manage([self.cloudflare()])
        self.assertEqual(self.ok('connections'), {'managed': True, 'profiles': [self.cloudflare()]})
        self.fails('probe', 'mine')
        self.fails('serve', 'mine', str(self.run_dir / 'inference.sock'))
        self.fails('configure', stdin=self.local('mine'))
        self.fails('configure', stdin=self.cloudflare() | {'name': 'Renamed', 'clientId': CLIENT_ID,
                                                           'clientSecret': CLIENT_SECRET})
        self.fails('probe', stdin=self.local('mine'))
        # Per-user credentials for the administrator profile; every other field locked.
        creds = {'clientId': CLIENT_ID, 'clientSecret': CLIENT_SECRET}
        self.assertEqual(self.ok('probe', stdin=self.cloudflare() | creds), {'models': [MODEL, 'other']})
        self.ok('configure', stdin=self.cloudflare() | creds)
        self.assertEqual(self.ok('probe', 'office'), {'models': [MODEL, 'other']})
        self.assertEqual(stat.S_IMODE((self.user / 'office.credentials.json').stat().st_mode), 0o600)
        # A writable policy is fatal, never a fallback to user profiles.
        self.system.chmod(0o666)
        self.fails('connections')

    # Probe and TLS

    def test_probe_local_and_unsaved(self):
        self.assertEqual(self.ok('probe', stdin=self.local() | {'model': ''}), {'models': [MODEL, 'other']})
        request = self.plain.log[-1]
        self.assertEqual((request['method'], request['path']), ('GET', '/v1/models'))
        self.assertNotIn('authorization', request['headers'])
        self.assertFalse(self.user.exists())

    def test_cloudflare_headers_over_verified_tls(self):
        self.require_tls()
        creds = {'clientId': CLIENT_ID, 'clientSecret': CLIENT_SECRET}
        self.ok('probe', stdin=self.cloudflare() | creds)
        headers = self.tls.log[-1]['headers']
        self.assertEqual((headers['cf-access-client-id'], headers['cf-access-client-secret']),
                         (CLIENT_ID, CLIENT_SECRET))
        self.assertNotIn('authorization', headers)
        self.tls.log.clear()
        self.fails('probe', stdin=self.cloudflare() | creds, trust=False)
        self.assertEqual(self.tls.log, [])

    def test_probe_auth_rejection(self):
        self.plain.mode = 'unauthorized'
        self.fails('probe', stdin=self.local())

    # Serving

    def test_streaming_passthrough_strips_client_headers(self):
        self.ok('configure', stdin=self.local())
        path = self.serve('lab')
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        status, _, body = exchange(self.unix(path), GET_MODELS)
        self.assertEqual((status, json.loads(body)['data']), (200, [{'object': 'model', 'id': MODEL}]))
        self.assertEqual(self.plain.log, [])  # answered by the broker itself
        request = chat(preserve_thinking=True, chat_template_kwargs={'preserve_thinking': True},
                       enable_thinking=False, max_completion_tokens=256)
        extra = (b'Authorization: Bearer none\r\nCookie: a=b\r\nX-Forwarded-For: 1.2.3.4\r\n'
                 b'Accept-Encoding: gzip, br\r\nx-session-id: abc\r\n')
        status, headers, body = exchange(self.unix(path), post(request, extra))
        self.assertEqual((status, headers['content-type']), (200, 'text/event-stream'))
        events = [e for e in body.split(b'\n\n') if e]
        self.assertEqual(events[0], b': loading')
        self.assertEqual(events[-1], b'data: [DONE]')
        self.assertEqual([json.loads(e[6:])['choices'][0]['delta'] for e in events[1:-1]], [{'content': 'xx'}] * 3)
        upstream = self.plain.log[-1]
        self.assertEqual(set(upstream['headers']),
                         {'host', 'accept', 'accept-encoding', 'content-type', 'content-length', 'connection',
                          'user-agent'})
        self.assertEqual(upstream['headers']['accept-encoding'], 'identity')
        self.assertEqual(upstream['body'], {k: v for k, v in request.items()
                                            if k not in ('preserve_thinking', 'chat_template_kwargs',
                                                         'enable_thinking')})
        self.assertFalse(Path(str(path) + '.offline').exists())

    def test_bearer_header_over_tls(self):
        self.require_tls()
        self.ok('configure', stdin=self.bearer() | {'token': TOKEN})
        path = self.serve('lan')
        status, _, body = exchange(self.unix(path), post(chat(stream=False)))
        self.assertEqual((status, json.loads(body)['choices'][0]['message']['content']), (200, 'hi'))
        self.assertEqual(self.tls.log[-1]['headers']['authorization'], 'Bearer ' + TOKEN)

    def test_strict_request_shape_and_caps(self):
        self.ok('configure', stdin=self.local())
        path = self.serve('lab')
        body_cap = 256 * 1024
        rejected = [
            post(chat(), path=b'/v1/completions'),
            post(chat(), path=b'/v1/chat/completions?x=1'),
            post(chat() | {'model': 'other'}),
            post(chat() | {'logit_bias': {}}),
            post(chat() | {'n': 2}),
            post({'model': MODEL, 'messages': [{'role': 'user', 'content': [
                {'type': 'image_url', 'image_url': {'url': 'file:///etc/passwd'}}]}]}),
            post(chat(), b'Transfer-Encoding: chunked\r\n'),
            post(chat(), b'X-Bad: a\r\nX-Bad: b\r\n'),
            b'GET http://evil.example/v1/models HTTP/1.1\r\n\r\n',
            b'POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: '
            + str(body_cap + 1).encode() + b'\r\n\r\n' + b' ' * (body_cap + 1),
            post(chat('x' * body_cap)),
        ]
        for raw in rejected:
            with self.subTest(raw=raw[:60]):
                status, headers, body = exchange(self.unix(path), raw)
                self.assertEqual((status, headers['x-should-retry']), (403, 'false'))
                self.assertEqual(json.loads(body)['error']['type'], 'invalid_request')
        self.assertEqual(self.plain.log, [])
        # Rejections are local and do not take the connection offline.
        status, _, _ = exchange(self.unix(path), post(chat()))
        self.assertEqual(status, 200)

    def test_credential_material_never_leaves(self):
        self.require_tls()
        self.ok('configure', stdin=self.bearer() | {'token': TOKEN})
        path = self.serve('lan')
        leaks = {
            'private key': '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n',
            'AWS access key': 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE',
            'GitHub token': 'token ghp_' + 'a1B2' * 9,
            'JSON Web Token': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N',
        }
        for kind, text in leaks.items():
            with self.subTest(kind=kind):
                status, _, body = exchange(self.unix(path), post(chat('see this: ' + text)))
                error = json.loads(body)['error']
                self.assertEqual((status, error['type']), (403, 'credential_blocked'))
                self.assertIn(kind, error['message'])
        status, _, body = exchange(self.unix(path), post(chat('my key is ' + TOKEN)))
        self.assertEqual(status, 403)
        self.assertNotIn(TOKEN.encode(), body)
        # Tool results are scanned like any other message.
        tool = chat()
        tool['messages'] += [{'role': 'assistant', 'content': '', 'tool_calls': [
            {'id': 'c1', 'type': 'function', 'function': {'name': 'bash', 'arguments': '{"command":"cat k"}'}}]},
            {'role': 'tool', 'tool_call_id': 'c1', 'content': leaks['private key']}]
        self.assertEqual(exchange(self.unix(path), post(tool))[0], 403)
        self.assertEqual(self.tls.log, [])
        # Ordinary code that merely talks about tokens and passwords is not blocked.
        status, _, _ = exchange(self.unix(path), post(chat('token = get_token()\npassword: str = ""')))
        self.assertEqual(status, 200)

    def assert_latched(self, path, raw=None):
        raw = raw or post(chat())
        status, headers, body = exchange(self.unix(path), raw)
        self.assertEqual((status, headers['x-should-retry']), (403, 'false'))
        marker = Path(str(path) + '.offline')
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
        upstream = self.plain.log[:]
        started = time.monotonic()
        status, headers, body = exchange(self.unix(path), post(chat()))
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual((status, json.loads(body)['error']['message']), (403, 'Inference offline'))
        self.assertEqual(self.plain.log, upstream)

    def test_auth_rejection_latches_offline(self):
        self.ok('configure', stdin=self.local())
        path = self.serve('lab')
        self.plain.mode = 'unauthorized'
        self.assert_latched(path)
        self.plain.mode = 'ok'
        self.assertEqual(exchange(self.unix(path), post(chat()))[0], 403)

    def test_redirect_is_not_followed(self):
        self.ok('configure', stdin=self.local())
        path = self.serve('lab')
        self.plain.mode = 'redirect'
        self.assert_latched(path)

    def test_timeout_latches_offline(self):
        self.constants = {'CHAT_TIMEOUT': 1}
        self.ok('configure', stdin=self.local())
        path = self.serve('lab')
        self.plain.mode = 'slow'
        self.assert_latched(path)

    def test_response_cap_latches_offline(self):
        self.constants = {'MAX_RESPONSE': 8192}
        self.ok('configure', stdin=self.local())
        path = self.serve('lab')
        self.plain.mode = 'large'
        status, _, body = exchange(self.unix(path), post(chat()))
        self.assertEqual(status, 200)
        self.assertIn(b'"type":"connection_error"', body.split(b'\n\n')[-2])
        self.assertTrue(Path(str(path) + '.offline').exists())

    def test_unreachable_server_latches_offline(self):
        self.ok('configure', stdin=self.local() | {'port': 1})
        self.assert_latched(self.serve('lab'))

    def test_socket_directory_must_be_private(self):
        self.ok('configure', stdin=self.local())
        self.run_dir.chmod(0o755)
        self.fails('serve', 'lab', str(self.run_dir / 'inference.sock'))
        self.fails('serve', 'lab', 'relative.sock')

    # Bridge

    def bridge(self, socket_path):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        process = subprocess.Popen([sys.executable, '-I', str(ENDPOINT / 'bridge.py'), str(socket_path), str(port)],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={'PATH': '/usr/bin:/bin'})
        self.processes.append(process)
        self.assertEqual(process.stdout.read(1), b'B')
        return lambda: socket.create_connection(('127.0.0.1', port))

    def test_bridge_relays_to_broker(self):
        self.ok('configure', stdin=self.local())
        connect = self.bridge(self.serve('lab'))
        status, _, body = exchange(connect, GET_MODELS)
        self.assertEqual((status, json.loads(body)['data'][0]['id']), (200, MODEL))
        status, _, body = exchange(connect, post(chat()))
        self.assertEqual((status, body.split(b'\n\n')[-2]), (200, b'data: [DONE]'))
        self.plain.mode = 'unauthorized'
        status, headers, _ = exchange(connect, post(chat()))
        self.assertEqual((status, headers['x-should-retry']), (403, 'false'))

    def test_bridge_answers_when_broker_is_gone(self):
        connect = self.bridge(self.run_dir / 'missing.sock')
        started = time.monotonic()
        for _ in range(20):
            status, headers, body = exchange(connect, post(chat()))
            self.assertEqual((status, headers['x-should-retry']), (403, 'false'))
            self.assertEqual(int(headers['content-length']), len(body))
            self.assertEqual(json.loads(body)['error']['message'], 'Inference offline')
        self.assertLess(time.monotonic() - started, 2)


if __name__ == '__main__':
    unittest.main()
