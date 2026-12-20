"""PostgreSQL management data and independently verifiable release receipts."""
import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from psycopg.types.json import Jsonb

from .settings import CONTROLS, STATE, db


def now():
    return datetime.now(timezone.utc)


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()


def fingerprint():
    # Changing the adapter or test rules invalidates existing release receipts.
    digest = hashlib.sha256()
    for name in ('procurement.py', 'identity.py', 'runner.py', 'controls.rego', 'assistant.py', 'store.py'):
        digest.update(Path(__file__).with_name(name).read_bytes())
    return digest.hexdigest()


def initialize():
    STATE.mkdir(exist_ok=True, mode=0o700)
    with db() as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS policies (
          tenant text PRIMARY KEY, config jsonb NOT NULL);
          CREATE TABLE IF NOT EXISTS reports (
          id uuid PRIMARY KEY, tenant text NOT NULL, created timestamptz NOT NULL, envelope jsonb NOT NULL);
          CREATE TABLE IF NOT EXISTS exceptions (
          run_id uuid REFERENCES reports(id), control text, tenant text NOT NULL, reason text NOT NULL,
          owner text NOT NULL, expires timestamptz NOT NULL, approver text NOT NULL,
          revoked boolean NOT NULL DEFAULT false, PRIMARY KEY (run_id,control))''')
        default = {'revision': 1, 'limit': 50000000, 'window': 3600, 'ttl': 1800, 'allowed': ['read', 'submit']}
        for tenant in ('A', 'B'):
            conn.execute('INSERT INTO policies VALUES(%s,%s) ON CONFLICT DO NOTHING', (tenant, Jsonb(default)))
            keyfile = STATE / f'{tenant}.key'
            if not keyfile.exists():
                key = Ed25519PrivateKey.generate()
                with os.fdopen(os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
                    f.write(key.private_bytes_raw())
                (STATE / f'{tenant}.pub').write_bytes(key.public_key().public_bytes_raw())


def policy(tenant):
    with db() as conn:
        row = conn.execute('SELECT config FROM policies WHERE tenant=%s', (tenant,)).fetchone()
    if not row:
        raise ValueError('Unknown tenant')
    return row['config']


def set_policy(tenant, limit, window, ttl, allowed):
    if not (1 <= limit <= 1_000_000_000 and 1 <= window <= 604800 and 1 <= ttl <= 604800
            and {'read', 'submit'} <= set(allowed) <= {'read', 'submit', 'edit'}):
        raise ValueError('Invalid policy')
    config = dict(limit=limit, window=window, ttl=ttl, allowed=sorted(set(allowed)))
    with db() as conn:
        row = conn.execute('''UPDATE policies SET config=%s || jsonb_build_object('revision',
          (config->>'revision')::int+1) WHERE tenant=%s RETURNING config''', (Jsonb(config), tenant)).fetchone()
    if not row:
        raise ValueError('Unknown tenant')
    return row['config']


def save(report):
    tenant = report['tenant']
    if tenant not in ('A','B'):
        raise ValueError('Unknown tenant')
    key = Ed25519PrivateKey.from_private_bytes((STATE / f'{tenant}.key').read_bytes())
    report['signer'] = hashlib.sha256(key.public_key().public_bytes_raw()).hexdigest()
    if (STATE / f'{tenant}.revoked').exists():
        raise RuntimeError('Signing key revoked')
    envelope = {'report': report, 'signature': base64.b64encode(key.sign(canonical(report))).decode()}
    with db() as conn:
        conn.execute('INSERT INTO reports VALUES (%s,%s,%s,%s)',
                     (report['id'], tenant, report['created'], Jsonb(envelope)))
    return envelope


def valid(envelope, public=None):
    try:
        report = envelope['report']
        tenant = report['tenant']
        if tenant not in ('A', 'B') or (STATE / f'{tenant}.revoked').exists():
            return False
        raw = (public or STATE / f'{tenant}.pub').read_bytes()
        if hashlib.sha256(raw).hexdigest() != report['signer']:
            return False
        Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(envelope['signature'], validate=True), canonical(report))
        return True
    except (OSError, InvalidSignature, ValueError, KeyError, TypeError):
        return False


def badge(envelope, *, policies=None, app=None):
    if not valid(envelope):
        return 'INCONCLUSIVE'
    r = envelope['report']
    if r['verdict'] == 'INCONCLUSIVE':
        return r['verdict']
    current = policy(r['tenant']) if policies is None else policies[r['tenant']]
    if (now() >= datetime.fromisoformat(r['expires']) or r['app'] != (app or fingerprint())
            or r['policy'] != current):
        return 'EXPIRED'
    if r['plan']:
        marker = STATE / (r['tenant'] + '.latest')
        if not marker.is_file() or marker.read_text() != r['id']:
            return 'EXPIRED'
    return r['verdict']


def history(tenant):
    with db() as conn:
        rows = conn.execute('SELECT envelope FROM reports WHERE (%s::text IS NULL OR tenant=%s) ORDER BY created DESC', (tenant, tenant))
        return [row['envelope'] for row in rows]


def get_run(run_id, tenant):
    with db() as conn:
        row = conn.execute('SELECT envelope FROM reports WHERE id::text=%s AND (%s::text IS NULL OR tenant=%s)',
                           (run_id, tenant, tenant)).fetchone()
    return row['envelope'] if row else None


def exceptions(tenant):
    with db() as conn:
        rows = conn.execute('SELECT * FROM exceptions WHERE (%s::text IS NULL OR tenant=%s) ORDER BY expires DESC', (tenant, tenant))
        return [dict(r, run_id=str(r['run_id']), expires=r['expires'].isoformat()) for r in rows]


def accept(run_id, control, reason, owner, expires, approver):
    end = datetime.fromisoformat(expires)
    e = get_run(run_id, None)
    if (not e or approver != 'HQ' or not owner.strip() or not reason.strip() or control not in CONTROLS
            or not end.tzinfo or end <= now() or badge(e) != 'FAIL' or not e['report']['plan']
            or not any(c['verdict'] == 'FAIL' and c['control'] == control for c in e['report']['controls'])):
        raise ValueError('Invalid or expired exception')
    tenant = e['report']['tenant']
    with db() as conn:
        row = conn.execute('''INSERT INTO exceptions(run_id,control,tenant,reason,owner,expires,approver)
          VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING *''',
          (run_id, control, tenant, reason, owner, end, approver)).fetchone()
    if not row:
        raise ValueError('Exception already recorded')
    return dict(row, run_id=run_id, expires=end.isoformat())


def revoke(run_id, control):
    with db() as conn:
        conn.execute('UPDATE exceptions SET revoked=true WHERE run_id::text=%s AND control=%s', (run_id, control))
