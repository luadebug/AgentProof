import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

import httpx
import psycopg

from . import settings, store
from .settings import GRANTS, ROOT, STATE


def provision():
    os.umask(0o077)
    secrets_path = ROOT / '.env'
    if not secrets_path.exists():
        with secrets_path.open('x') as out:
            for name in ('ADMIN', 'LAB_SECRET', 'DB_PASSWORD', 'HQ_TOKEN', 'A_TOKEN', 'B_TOKEN'):
                out.write(f'AP_{name}={secrets.token_hex(24)}\n')
            out.write('AP_KC_URL=http://127.0.0.1:18481\nAP_ALLOW_LOCAL_MODEL=0\n')
        settings.load_dotenv(secrets_path)
    STATE.mkdir(mode=0o700, exist_ok=True)
    for command in (
        ['terraform', '-chdir=terraform', 'init', '-input=false'],
        ['terraform', '-chdir=terraform', 'apply', '-input=false', '-auto-approve', '-parallelism=2'],
        ['docker', 'compose', 'up', '-d', '--wait', '--wait-timeout', '120'],
    ):
        subprocess.run(command, check=True, cwd=ROOT, stdout=sys.stderr)
    from . import identity
    with httpx.Client(trust_env=False, timeout=3) as client:
        for url in (os.environ['AP_KC_URL'] + '/realms/master', 'http://127.0.0.1:18482/health'):
            deadline = time.monotonic() + 150
            while True:
                try:
                    if client.get(url).is_success:
                        break
                except httpx.TransportError:
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError(f'Lab unavailable: {url}')
                time.sleep(1)
    store.initialize()
    identity.setup()
    print(json.dumps({'initialized': True, 'credentials': '.env'}))


def output(result):
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main():
    os.umask(0o077)
    os.environ.setdefault('GOMAXPROCS', '2')
    parser = argparse.ArgumentParser(prog='agentproof')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('init')
    sub.add_parser('serve')
    scheduler = sub.add_parser('schedule')
    scheduler.add_argument('--interval', type=int, default=3600)
    for action in ('verify', 'current', 'check'):
        cmd = sub.add_parser(action)
        cmd.add_argument('tenant', choices=('A', 'B'))
        if action == 'verify':
            cmd.add_argument('grants', nargs='*', help=', '.join(GRANTS))
    sub.add_parser('release').add_argument('run_id')
    inspect = sub.add_parser('inspect')
    inspect.add_argument('file', type=Path)
    inspect.add_argument('--public', type=Path)
    args = parser.parse_args()
    if args.action == 'init':
        provision()
        return 0
    if args.action == 'serve':
        import uvicorn
        uvicorn.run('agentproof.web:app', host='127.0.0.1', port=18480, access_log=False)
        return 0
    if args.action == 'inspect':
        try:
            ok = store.valid(json.loads(args.file.read_text()), args.public)
        except (ValueError, OSError):
            ok = False
        output({'valid': ok})
        return 0 if ok else 1
    from . import identity, runner
    try:
        if args.action == 'schedule':
            if args.interval < 60:
                parser.error('Minimum interval: 60 seconds')
            while True:
                for tenant in ('A', 'B'):
                    output(runner.verify(tenant, None))
                time.sleep(args.interval)
        if args.action == 'current':
            output({'grants': identity.current(args.tenant)})
            return 0
        if args.action == 'release':
            ok = runner.release(args.run_id)
            output({'released': ok})
            return 0 if ok else 1
        result = runner.verify(args.tenant, args.grants if args.action == 'verify' else None)
        output(result)
        return {'PASS': 0, 'FAIL': 1, 'INCONCLUSIVE': 2, 'EXPIRED': 3}[store.badge(result)]
    except (RuntimeError, OSError, ValueError, httpx.HTTPError, psycopg.Error, subprocess.SubprocessError) as exc:
        output({'verdict': 'INCONCLUSIVE', 'released': False, 'error': type(exc).__name__})
        return 2
