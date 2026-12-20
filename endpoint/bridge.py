"""Run only inside the session network namespace, after loopback is up.

Usage: bridge.py [SOCKET PORT]. The sandbox runs it without arguments.
"""
import os
import select
import socket
import socketserver
import sys
import threading
import time

SOCKET = '/run/inference.sock'
PORT = 18471
BACKOFF = 5
IDLE = 280
BODY = b'{"error":{"message":"Inference offline","type":"connection_error"}}'
UNAVAILABLE = (b'HTTP/1.1 403 Offline\r\nConnection: close\r\nx-should-retry: false\r\n'
               b'Content-Type: application/json\r\nContent-Length: ' + str(len(BODY)).encode() + b'\r\n\r\n' + BODY)


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(10)
        server = self.server
        try:
            # After a failed connect every request is answered at once for a while, so a retrying
            # client cannot turn a missing broker into a busy loop.
            if time.monotonic() < server.retry_at:
                client.sendall(UNAVAILABLE)
                return
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:
                broker.settimeout(10)
                try:
                    broker.connect(server.path)
                except OSError:
                    server.offline()
                    client.sendall(UNAVAILABLE)
                    return
                self.relay(client, broker)
        except OSError:
            # A cancelled request must not stop later requests from this session.
            return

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

    def __init__(self, path, port):
        super().__init__(('127.0.0.1', port), Relay)
        self.path = path
        self.retry_at = 0.0
        self.lock = threading.Lock()

    def offline(self):
        with self.lock:
            self.retry_at = time.monotonic() + BACKOFF

    def handle_error(self, request, address):
        pass


def serve(path, port):
    with Bridge(path, port) as server:
        os.write(1, b'B')
        os.close(1)
        server.serve_forever()


if __name__ == '__main__':
    args = sys.argv[1:]
    if args and len(args) != 2:
        sys.exit('usage: bridge.py [SOCKET PORT]')
    serve(args[0] if args else SOCKET, int(args[1]) if args else PORT)
