"""HTTPS gateway for laptops on the office LAN or a VPN such as Cisco AnyConnect.

The origin listens only on loopback and handles no credentials. This gateway terminates TLS on one
address, admits a request only when it carries one laptop's bearer token, and forwards it without the
token. Caddy does the TLS and proxying; this script keeps the tokens and builds Caddy's configuration.

    lan.py token NAME           create a token for one laptop and print it once
    lan.py revoke NAME          delete that laptop's token
    lan.py list                 print the laptop names
    lan.py serve IP:PORT CERT KEY
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

ORIGIN = '127.0.0.1:18471'
NAME = re.compile(r'[A-Za-z0-9_-]{1,64}')


def store():
    base = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return base / 'agentproof-qwen' / 'lan-tokens.json'


def load(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


def save(path, tokens):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)  # mode 0600
    with os.fdopen(fd, 'w') as f:
        json.dump(tokens, f, indent=1)
    os.replace(tmp, path)


def listen_address(value):
    host, sep, port = value.rpartition(':')
    address = ipaddress.ip_address(host.strip('[]'))
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError('expected IP:PORT')
    # One interface only: never every address, and loopback has the origin already.
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        raise ValueError('use the workstation address on the LAN or VPN')
    return f'{host}:{port}'


def config(listen, cert, key, tokens, origin=ORIGIN):
    if not tokens:
        raise ValueError('no laptop tokens; create one with "lan.py token NAME"')
    return {
        'admin': {'disabled': True, 'config': {'persist': False}},
        'apps': {
            'http': {'servers': {'lan': {
                'listen': [listen],
                'automatic_https': {'disable': True},
                'tls_connection_policies': [{}],
                'routes': [
                    {'match': [{'header': {'Authorization': [f'Bearer {t}' for t in tokens]}}],
                     'handle': [{'handler': 'reverse_proxy', 'upstreams': [{'dial': origin}],
                                 # Stream heartbeats and tokens as they arrive.
                                 'flush_interval': -1,
                                 'headers': {'request': {'delete': ['Authorization']}}}],
                     'terminal': True},
                    {'handle': [{'handler': 'static_response', 'status_code': 401}]},
                ],
            }}},
            'tls': {'certificates': {'load_files': [{'certificate': str(cert), 'key': str(key)}]}},
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('token', 'revoke'):
        commands.add_parser(name).add_argument('name')
    commands.add_parser('list')
    serve = commands.add_parser('serve')
    serve.add_argument('listen')
    serve.add_argument('cert', type=Path)
    serve.add_argument('key', type=Path)
    args = parser.parse_args(argv)

    path = store()
    tokens = load(path)
    if args.command in ('token', 'revoke') and not NAME.fullmatch(args.name):
        parser.error('NAME: letters, digits, "_" and "-", up to 64')
    if args.command == 'token':
        if args.name in tokens:
            parser.error(f'{args.name} already has a token; revoke it first')
        tokens[args.name] = secrets.token_urlsafe(32)
        save(path, tokens)
        print(tokens[args.name])
    elif args.command == 'revoke':
        if tokens.pop(args.name, None) is None:
            parser.error(f'no token for {args.name}')
        save(path, tokens)
        print(f'Revoked {args.name}. Restart the gateway to apply.', file=sys.stderr)
    elif args.command == 'list':
        print('\n'.join(sorted(tokens)))
    else:
        try:
            doc = config(listen_address(args.listen), args.cert.resolve(strict=True),
                         args.key.resolve(strict=True), list(tokens.values()))
        except (ValueError, FileNotFoundError) as error:
            parser.error(str(error))
        # The tokens reach Caddy through a pipe, never a file it could leave behind.
        caddy = subprocess.Popen(['caddy', 'run', '--config', '/dev/stdin'], stdin=subprocess.PIPE)
        caddy.stdin.write(json.dumps(doc).encode())
        caddy.stdin.close()
        try:
            return caddy.wait()
        except KeyboardInterrupt:
            caddy.terminate()
            return caddy.wait()
    return 0


if __name__ == '__main__':
    sys.exit(main())
