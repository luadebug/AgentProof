"""Sign or review an offline snapshot of `agentproof-endpoint events`.

A signature binds the export to a key, not to an untampered or complete log.
Obtain the review key independently of the bundle. No operation changes policy.
"""
import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = 'agentproof.evidence.v1'
STAMP = '%Y-%m-%dT%H:%M:%S.%fZ'
FIELDS = {'time', 'endpoint', 'employee', 'agent', 'session', 'policy', 'action', 'outcome', 'reviewer'}
OUTCOMES = {
    'session': {'starting', 'failed', 'stopped', 'interrupted', 'applied', 'rejected', 'conflict'},
    'launch': {'protected'},
    'original_delete': {'denied'},
    'git_push': {'denied'},
    'git_metadata': {'denied'},
    'inference': {'proposed', 'denied'},
    'workspace': {'proposed'},
    'review': {'selected', 'rejected'},
    'apply': {'committed'},
    'intervention': {'allowed', 'denied'},
    'hidden_text': {'removed'},
    'mcp_tool': {'hidden'},
    'config_finding': {'danger', 'unreviewed'},
    **{action: {action} for action in ('trust', 'accept', 'baseline', 'exclude', 'quarantine', 'restore', 'delete')},
}
EXTRA = {
    'workspace.proposed': {'count', 'files'},
    'review.selected': {'selected', 'rejected'},
    'review.rejected': {'rejected'},
    'hidden_text.removed': {'count'},
    'mcp_tool.hidden': {'rules'},
}
FILE_KINDS = {'add', 'delete', 'replace', 'edit', 'truncate'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON field')
        result[key] = value
    return result


def read_json(stream):
    return json.loads(stream.read().decode('utf-8'), object_pairs_hook=unique_fields)


def check_time(value, latest):
    require(isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z', value),
            'expected a UTC timestamp with six fractional digits')
    datetime.strptime(value, STAMP)
    require(value <= latest, 'timestamp is in the future or events are not newest first')


def integer(value):
    return type(value) is int and 0 <= value <= 0xffffffff


def account(value):
    """A POSIX uid, or a Windows SID string: bundles are verified on any operating system."""
    return integer(value) or (type(value) is str and len(value) <= 184 and
                              re.fullmatch(r'S-1-[0-9]{1,13}(-[0-9]{1,10}){1,15}', value) is not None)


def check_event(event, exporting):
    require(isinstance(event, dict) and FIELDS <= event.keys(), 'missing event fields')
    action, outcome = event['action'], event['outcome']
    require(isinstance(action, str) and isinstance(outcome, str) and outcome in OUTCOMES.get(action, ()),
            'unknown action or outcome')
    name = action + '.' + outcome
    if exporting:
        # Affected paths are never part of the signed schema, even for a single file.
        require(isinstance(event.pop('path', None), str), 'invalid path field')
    extra = EXTRA.get(name, set())
    config = action in ('config_finding', 'trust', 'baseline', 'exclude', 'quarantine', 'restore', 'delete')
    if action == 'intervention':
        extra = {'kind', 'count', 'automatic'}
        require(event.get('kind') in ('delete', 'rewrite', 'instructions', 'space', 'phrase') and
                type(event.get('automatic')) is bool, 'invalid intervention')
    if config or (action == 'intervention' and event['kind'] == 'instructions'):
        extra = extra | {'family', 'sha256', 'rules'}
        require(event.get('family') in ('instructions', 'memory', 'skill', 'extension', 'tool', 'hook', 'mcp', 'subagent',
                                        'document'), 'invalid family')
        require(isinstance(event.get('sha256'), str) and re.fullmatch('[0-9a-f]{64}|', event['sha256']), 'invalid hash')
        if exporting:
            for local in ('root', 'entry', 'object', 'name'):
                event.pop(local, None)
        extra = extra | {'scope'}
    if 'rules' in extra:
        require(isinstance(event.get('rules'), list) and all(isinstance(rule, str) and re.fullmatch('[A-Za-z0-9_:.-]{1,128}', rule)
                for rule in event['rules']), 'invalid rules')
    if action == 'mcp_tool' and exporting:
        event.pop('tool', None)
    if config:
        require(event.get('scope') in ('project', 'host') and event['session'] == 'config' and
                event['policy'] == 'config', 'invalid configuration scope')
    else:
        require(isinstance(event['session'], str) and re.fullmatch('[0-9a-f]{32}', event['session']), 'invalid session')
        require(isinstance(event['policy'], str) and re.fullmatch('[0-9a-f]{64}', event['policy']), 'invalid policy digest')
    require(event.keys() - FIELDS <= extra, 'unexpected event field')
    require(isinstance(event['endpoint'], str) and re.fullmatch(r'[\w.-]{1,255}', event['endpoint']), 'invalid endpoint')
    agent = event['agent']
    require(isinstance(agent, str) and 0 < len(agent) <= 255 and agent.isprintable() and
            '/' not in agent and '\\' not in agent, 'invalid agent name')
    require(account(event['employee']), 'invalid employee')
    require(account(event['reviewer']) or (event['reviewer'] is None and action not in ('review', 'apply')),
            'invalid reviewer')
    for field in ('count', 'selected', 'rejected'):
        if field in event:
            require(integer(event[field]), 'invalid change count')
    if 'files' in event:
        files = event['files']
        require(isinstance(files, dict) and files.keys() <= FILE_KINDS and all(map(integer, files.values())),
                'invalid file totals')
        require('count' not in event or sum(files.values()) <= event['count'], 'file totals exceed change count')
    return name


def summarize(payload, expected_policy, exporting):
    require(isinstance(payload, dict) and payload.keys() == {'schema', 'created', 'events'} and
            payload['schema'] == SCHEMA, 'unknown evidence format')
    check_time(payload['created'], datetime.now(timezone.utc).strftime(STAMP))
    events = payload['events']
    require(isinstance(events, list) and events, 'expected a nonempty array of events')
    outcomes = Counter()
    sessions = {}
    proposals = {}
    decisions = {}
    latest = payload['created']
    for event in events:
        name = check_event(event, exporting)
        check_time(event['time'], latest)
        latest = event['time']
        if event['session'] == 'config':
            outcomes[name] += 1
            continue
        require(expected_policy is None or event['policy'] == expected_policy, 'policy digest mismatch')
        session = event['session']
        identity = (event['policy'], event['employee'], event['agent'], event['endpoint'])
        require(sessions.setdefault(session, identity) == identity, 'inconsistent session identity or policy')
        outcomes[name] += 1
        if name == 'workspace.proposed':
            require(session not in proposals, 'duplicate workspace proposal')
            proposals[session] = event.get('count')
        elif event['action'] == 'review':
            require(session not in decisions, 'duplicate review decision')
            decisions[session] = event

    # A full rejection has no selected count. Never count the session ending as
    # another decision, or mistake a selection that hit a conflict for a commit.
    approved = rejected = 0
    for session, decision in decisions.items():
        count = proposals.get(session)
        selected = decision.get('selected') if decision['outcome'] == 'selected' else 0
        refused = decision.get('rejected')
        if count is not None and selected is not None:
            require(selected <= count and refused in (None, count - selected), 'inconsistent review counts')
            refused = count - selected
        approved = approved + selected if approved is not None and selected is not None else None
        rejected = rejected + refused if rejected is not None and refused is not None else None
    return {
        'created': payload['created'], 'events': len(events), 'sessions': len(sessions),
        'policies': sorted({identity[0] for identity in sessions.values()}), 'outcomes': outcomes,
        'denied': sum(n for name, n in outcomes.items() if name.endswith('.denied')),
        'proposed': None if None in proposals.values() else sum(proposals.values()),
        'approved': approved, 'rejected': rejected, 'committed': outcomes['apply.committed'],
        'conflicts': outcomes['session.conflict'], 'interrupted': outcomes['session.interrupted'],
        'failed': outcomes['session.failed'],
    }


def create(path, data):
    with open(path, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        stream.write(data)


def keygen(args):
    # On Windows Python 3.13+ creates mode-0700 directories with a restricted
    # ACL. Link the staged key into place without inheriting a broader ACL or
    # ever opening an existing destination for writing.
    require(os.name != 'nt' or sys.version_info >= (3, 13), 'Windows key generation requires Python 3.13+')
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    with tempfile.TemporaryDirectory(dir=args.private_key.parent) as folder:
        staged = Path(folder) / 'key.pem'
        create(staged, private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        create(args.public_key, public.public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
        try:
            os.link(staged, args.private_key)
        except OSError:
            args.public_key.unlink()
            raise
    return public, {}


def private_handle(stream):
    """Windows: the open key's owner is this account and only it, SYSTEM, Administrators or OWNER RIGHTS are allowed."""
    import msvcrt
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import locations
    import winfiles
    owner, entries = winfiles.identity(msvcrt.get_osfhandle(stream.fileno()))
    account = locations.account()
    return owner == account and all(principal in {account, 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4'}
                                    for principal, _ in entries)


def export(args):
    with args.private_key.open('rb') as stream:
        require(os.name != 'posix' or not os.fstat(stream.fileno()).st_mode & 0o077,
                'signing key must not be accessible to group or others')
        if os.name == 'nt':
            require(private_handle(stream), 'signing key must not be accessible to group or others')
        private = serialization.load_pem_private_key(stream.read(), password=None)
    require(isinstance(private, Ed25519PrivateKey), 'expected an Ed25519 signing key')
    events = read_json(sys.stdin.buffer)
    payload = {'schema': SCHEMA, 'created': datetime.now(timezone.utc).strftime(STAMP), 'events': events}
    summary = summarize(payload, args.expected_policy, exporting=True)
    signature = private.sign(canonical(payload))
    create(args.output, canonical({'payload': payload, 'signature': base64.b64encode(signature).decode('ascii')}))
    return private.public_key(), summary


def verify(args):
    public = serialization.load_pem_public_key(args.public_key.read_bytes())
    require(isinstance(public, Ed25519PublicKey), 'expected an Ed25519 review key')
    with args.input.open('rb') as stream:
        bundle = read_json(stream)
    require(isinstance(bundle, dict) and bundle.keys() == {'payload', 'signature'}, 'invalid bundle')
    encoded = bundle['signature']
    require(isinstance(encoded, str), 'invalid signature')
    signature = base64.b64decode(encoded, validate=True)
    require(base64.b64encode(signature).decode('ascii') == encoded, 'invalid signature encoding')
    try:
        public.verify(signature, canonical(bundle['payload']))
    except InvalidSignature:
        raise ValueError('invalid signature for the supplied review key') from None
    return public, summarize(bundle['payload'], args.expected_policy, exporting=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    keys = commands.add_parser('keygen', help='create a fresh Ed25519 key pair without overwriting files')
    keys.add_argument('--private-key', type=Path, required=True)
    keys.add_argument('--public-key', type=Path, required=True)
    keys.set_defaults(run=keygen)
    sign = commands.add_parser('export', help='read events from stdin, remove paths and sign a new bundle')
    sign.add_argument('--private-key', type=Path, required=True)
    sign.add_argument('--output', type=Path, required=True)
    sign.set_defaults(run=export)
    review = commands.add_parser('verify', help='verify a bundle against an independently obtained public key')
    review.add_argument('--public-key', type=Path, required=True)
    review.add_argument('--input', type=Path, required=True)
    review.set_defaults(run=verify)
    for command in (sign, review):
        command.add_argument('--expected-policy', help='require this SHA-256 policy digest on every event')
    args = parser.parse_args()
    try:
        public, summary = args.run(args)
    except (ValueError, TypeError, OSError, RecursionError, UnsupportedAlgorithm) as error:
        print(json.dumps({'error': str(error)}), file=sys.stderr)
        return 1
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    summary['key_sha256'] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
