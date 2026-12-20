"""The LAN gateway, through a real Caddy, in front of a fake origin on loopback."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

import lan


class Origin(BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        Origin.seen.append(self.headers.get('Authorization'))
        body = json.dumps({'data': [{'id': 'qwen2.5-7b'}]}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Gateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        tmp = Path(cls.dir.name)
        cls.cert, key = tmp / 'cert.pem', tmp / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
                        '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cls.cert],
                       check=True, capture_output=True)
        cls.origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
        threading.Thread(target=cls.origin.serve_forever, daemon=True).start()
        cls.port = free_port()
        doc = lan.config(f'127.0.0.1:{cls.port}', cls.cert, key, ['laptop-one', 'laptop-two'],
                         origin=f'127.0.0.1:{cls.origin.server_address[1]}')
        env = dict(os.environ, XDG_DATA_HOME=str(tmp), XDG_CONFIG_HOME=str(tmp), HOME=str(tmp))
        cls.caddy = subprocess.Popen(['caddy', 'run', '--config', '/dev/stdin'], stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        cls.caddy.stdin.write(json.dumps(doc).encode())
        cls.caddy.stdin.close()
        deadline = time.monotonic() + 20
        while True:
            try:
                socket.create_connection(('127.0.0.1', cls.port), timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline or cls.caddy.poll() is not None:
                    raise
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.caddy.terminate()
        cls.caddy.wait()
        cls.origin.shutdown()
        cls.origin.server_close()
        cls.dir.cleanup()

    def get(self, authorization=None):
        conn = http.client.HTTPSConnection('127.0.0.1', self.port, timeout=10,
                                           context=ssl.create_default_context(cafile=self.cert))
        headers = {'Authorization': authorization} if authorization else {}
        conn.request('GET', '/v1/models', headers=headers)
        response = conn.getresponse()
        response.read()
        conn.close()
        return response.status

    def test_each_laptop_token_reaches_the_origin_without_the_token(self):
        Origin.seen.clear()
        self.assertEqual(self.get('Bearer laptop-one'), 200)
        self.assertEqual(self.get('Bearer laptop-two'), 200)
        self.assertEqual(Origin.seen, [None, None])

    def test_missing_wrong_or_altered_tokens_never_reach_the_origin(self):
        Origin.seen.clear()
        for authorization in (None, 'Bearer laptop-three', 'Bearer LAPTOP-ONE', 'Bearer laptop-on',
                              'Bearer laptop-one2', 'laptop-one', 'Basic bGFwdG9wLW9uZQ=='):
            with self.subTest(authorization=authorization):
                self.assertEqual(self.get(authorization), 401)
        self.assertEqual(Origin.seen, [])


class Configuration(unittest.TestCase):
    def test_the_gateway_listens_on_one_lan_or_vpn_address(self):
        self.assertEqual(lan.listen_address('10.0.0.5:8443'), '10.0.0.5:8443')
        for value in ('0.0.0.0:8443', '127.0.0.1:8443', '[::]:8443', '10.0.0.5', '10.0.0.5:0',
                      'qwen.local:8443'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                lan.listen_address(value)

    def test_no_tokens_means_no_gateway(self):
        with self.assertRaises(ValueError):
            lan.config('10.0.0.5:8443', 'cert.pem', 'key.pem', [])

    def test_tokens_are_private_and_revocable(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, XDG_CONFIG_HOME=tmp)
            run = lambda *args: subprocess.run(['python', '-I', Path(lan.__file__), *args], env=env,
                                               capture_output=True, text=True)
            token = run('token', 'laptop-1').stdout.strip()
            self.assertGreaterEqual(len(token), 43)
            path = Path(tmp, 'agentproof-qwen', 'lan-tokens.json')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            self.assertNotEqual(run('token', 'laptop-1').returncode, 0)
            self.assertEqual(run('list').stdout.split(), ['laptop-1'])
            self.assertEqual(run('revoke', 'laptop-1').returncode, 0)
            self.assertEqual(run('list').stdout.split(), [])


if __name__ == '__main__':
    unittest.main()
