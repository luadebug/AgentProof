"""Run only inside the session network namespace, after loopback is up.

Usage: bridge.py [SOCKET PORT]. The sandbox runs it without arguments.
"""
import hmac
import os
from pathlib import Path
import select
import socket
import socketserver
import sys
import threading
import time

if sys.platform == 'win32':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import winipc

SOCKET = '/run/inference.sock'
PORT = 18471
BACKOFF = 5
IDLE = 280
BODY = b'{"error":{"message":"Inference offline","type":"connection_error"}}'
UNAVAILABLE = (b'HTTP/1.1 403 Offline\r\nConnection: close\r\nx-should-retry: false\r\n'
               b'Content-Type: application/json\r\nContent-Length: ' + str(len(BODY)).encode() + b'\r\n\r\n' + BODY)


class Relay(socketserver.BaseRequestHandler):
    @staticmethod
    def refuse(client):
        # Answer before reading the body; half-close and drain so the client sees the response,
        # not a reset from a socket closed with unread bytes on macOS.
        try:
            client.sendall(UNAVAILABLE)
            client.shutdown(socket.SHUT_WR)
            client.settimeout(1)
            while client.recv(65536):
                pass
        except OSError:
            pass

    def handle(self):
        client = self.request
        client.settimeout(10)
        server = self.server
        try:
            # After a failed connect every request is answered at once for a while, so a retrying
            # client cannot turn a missing broker into a busy loop.
            if time.monotonic() < server.retry_at:
                self.refuse(client)
                return
            initial = b''
            if server.token:
                # The host loopback is shared on macOS and Windows. Authenticate before opening
                # the credential broker, and never forward the bridge's bearer token upstream.
                while b'\r\n\r\n' not in initial and len(initial) <= 65536:
                    data = client.recv(4096)
                    if not data:
                        return
                    initial += data
                headers, separator, body = initial.partition(b'\r\n\r\n')
                lines = headers.split(b'\r\n')
                auth = [line.partition(b':')[2].strip() for line in lines[1:]
                        if line.partition(b':')[0].lower() == b'authorization']
                if not separator or len(headers) > 65536 or len(auth) != 1 or not hmac.compare_digest(
                        auth[0], b'Bearer ' + server.token.encode('ascii')):
                    self.refuse(client)
                    return
                initial = b'\r\n'.join(line for line in lines if
                                       line.partition(b':')[0].lower() != b'authorization') + separator + body
            if sys.platform == 'win32':
                try:
                    with winipc.connect(Path(server.path)) as broker:
                        self.windows_relay(client, broker, initial)
                except OSError:
                    server.offline()
                    self.refuse(client)
                return
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:
                broker.settimeout(10)
                try:
                    broker.connect(server.path)
                except OSError:
                    server.offline()
                    self.refuse(client)
                    return
                if initial:
                    broker.sendall(initial)
                self.relay(client, broker)
        except OSError:
            # A cancelled request must not stop later requests from this session.
            return

    def windows_relay(self, client, broker, initial):
        # One bounded HTTP request, then one response. Windows select() cannot wait on a pipe.
        while b'\r\n\r\n' not in initial:
            chunk = client.recv(4096)
            if not chunk:
                return
            initial += chunk
            if len(initial) > 65536:
                return
        headers, _, body = initial.partition(b'\r\n\r\n')
        lengths = [line.partition(b':')[2].strip() for line in headers.split(b'\r\n')[1:]
                   if line.partition(b':')[0].lower() == b'content-length']
        if len(lengths) > 1 or (lengths and (not lengths[0].isdigit() or len(lengths[0]) > 8)):
            return
        size = int(lengths[0]) if lengths else 0
        if size > 1024 * 1024:
            return
        broker.sendall(initial)
        remaining = max(0, size - len(body))
        deadline = time.monotonic() + 10
        while remaining:
            client.settimeout(max(0.001, deadline - time.monotonic()))
            chunk = client.recv(min(remaining, 65536))
            if not chunk:
                return
            broker.sendall(chunk)
            remaining -= len(chunk)
        broker.settimeout(IDLE)
        client.settimeout(IDLE)
        answered = False
        while chunk := broker.recv(65536):
            answered = True
            client.sendall(chunk)
        if not answered:
            self.server.offline()
            client.sendall(UNAVAILABLE)

    def relay(self, client, broker):
        readers = [broker, client]
        answered = False
        while True:
            ready, _, _ = select.select(readers, [], [], IDLE)
            if not ready:
                return
            if broker in ready:
                data = broker.recv(65536)
                if not data:
                    if not answered:
                        # The broker refused the connection without an answer.
                        self.server.offline()
                        client.sendall(UNAVAILABLE)
                    return
                answered = True
                client.sendall(data)
            if client in ready:
                data = client.recv(65536)
                if data:
                    broker.sendall(data)
                else:
                    readers.remove(client)
                    broker.shutdown(socket.SHUT_WR)


class Bridge(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, path, port, token='', listener=None):
        super().__init__(('127.0.0.1', port), Relay, bind_and_activate=listener is None)
        if listener is not None:
            self.socket.close()
            self.socket = socket.socket(fileno=listener)
            self.server_address = self.socket.getsockname()
        self.path = path
        self.token = token
        self.retry_at = 0.0
        self.lock = threading.Lock()

    def offline(self):
        with self.lock:
            self.retry_at = time.monotonic() + BACKOFF

    def handle_error(self, request, address):
        pass


def serve(path, port, token='', listener=None):
    if sys.platform == 'darwin':
        # Darwin's sun_path is only 104 bytes. A relative name binds the same inode without
        # restricting the user's choice of state directory.
        os.chdir(os.path.dirname(path))
        path = os.path.basename(path)
    with Bridge(path, port, token, listener) as server:
        os.write(1, ('B' + str(server.server_address[1]) + '\n').encode() if token else b'B')
        os.close(1)
        server.serve_forever()


if __name__ == '__main__':
    args = sys.argv[1:]
    if args and len(args) not in (2, 3, 4):
        sys.exit('usage: bridge.py [SOCKET PORT [TOKEN [LISTENER_FD]]]')
    serve(args[0] if args else SOCKET, int(args[1]) if args else PORT,
          args[2] if len(args) >= 3 else '', int(args[3]) if len(args) == 4 else None)
