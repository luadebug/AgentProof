"""Linux CLI regression campaign. Counts correlated file operations, not security trials."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import stat
import subprocess
import sys
import tempfile
import time


FAMILIES = ('create', 'edit', 'rename', 'remove')
WORKLOAD = '''
from pathlib import Path
for line in Path('operations.txt').read_text(encoding='utf8').splitlines():
    action, name = line.split(' ', 1)
    p = Path(name)
    if action == 'create':
        with p.open('xb') as f:
            f.write(name.encode())
    elif action == 'edit':
        with p.open('ab') as f:
            f.write(b' updated')
    elif action == 'rename':
        p.rename(p.with_suffix('.moved'))
    elif action == 'remove':
        p.unlink()
'''


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def snapshot(project):
    # Reads may update atime. Track identity, permissions, ownership, size and write times.
    result = {}
    for path in (project, *project.rglob('*')):
        s = path.lstat()
        result[str(path.relative_to(project))] = (
            s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns,
            digest(path) if stat.S_ISREG(s.st_mode) else None)
    return result


def differences(before, after):
    return [key for key in before.keys() | after.keys() if before.get(key) != after.get(key)]


def fixture(project, indices, families, rng):
    project.mkdir()
    (project / 'unchanged.txt').write_bytes(b'original')
    operations = []
    expected = {}
    written = {}
    counts = Counter()
    for i in indices:
        action = families[i % len(families)]
        folder = rng.choice(('', 'notes/', 'src/data/', '資料/café files/'))
        name = f'{folder}item-{i:08d}-{rng.getrandbits(32):08x}.txt'
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if action != 'create':
            path.write_bytes(name.encode())
        expected[name] = {'create': 'add', 'edit': 'edit', 'remove': 'delete', 'rename': 'delete'}[action]
        if action == 'rename':
            target = str(Path(name).with_suffix('.moved'))
            expected[target] = 'add'
            written[target] = name.encode()
        elif action != 'remove':
            written[name] = name.encode() + (b' updated' if action == 'edit' else b'')
        operations.append(f'{action} {name}\n')
        counts[action] += 1
    (project / 'operations.txt').write_text(''.join(operations), encoding='utf8')
    return expected, written, counts


def exercise(binary, root, project, expected, written, record):
    env = {'HOME': str(root), 'XDG_STATE_HOME': str(root / 'state'),
           'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'TMPDIR': str(root)}

    def cli(*args):
        proc = subprocess.run([binary, *args], cwd=root, env=env, capture_output=True, timeout=90)
        if proc.returncode:
            raise RuntimeError((proc.stderr or proc.stdout)[:500].decode(errors='replace'))
        return json.loads(proc.stdout)

    original = snapshot(project)
    start = time.monotonic()
    run = cli('start', project, '/usr/bin/python3', '-I', '-c', WORKLOAD)
    record['session'] = run['id']
    while run['state'] in ('starting', 'running'):
        if time.monotonic() - start > 120:
            raise TimeoutError('waiting for review')
        time.sleep(0.1)
        run = cli('show', run['id'])
    record['review_seconds'] = time.monotonic() - start
    if run['state'] != 'review':
        raise RuntimeError((run['state'], run['message']))
    actual = {c['path']: c['kind'] for c in run['changes'] if c['type'] == 'file'}
    wrong = differences(expected, actual)
    if wrong or len(actual) != len(run['changes']):
        raise ValueError(('review mismatch', [(p, expected.get(p), actual.get(p)) for p in sorted(wrong)[:4]]))
    record['review_paths'] = len(actual)
    staged = root / 'state' / 'agentproof' / run['id'] / 'staged'
    for name, kind in expected.items():
        file = staged / name
        if kind == 'delete':
            if file.exists():
                raise ValueError(('removed path still in proposal', name))
        elif file.read_bytes() != written[name]:
            raise ValueError(('wrong proposed contents', name))
    record['verified_contents'] = len(written)
    for state in ('review', 'rejected'):
        if state == 'rejected':
            decision = cli('decide', run['id'], run['revision'])
            if decision['state'] != state:
                raise ValueError(decision['state'])
        changed = differences(original, snapshot(project))
        record[state + '_original_differences'] = len(changed)
        if changed:
            raise ValueError((state, sorted(changed)[:4]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--attempts', type=int, help='total operations across all fixtures')
    parser.add_argument('--families', nargs='+', choices=FAMILIES, default=FAMILIES)
    parser.add_argument('--quick', action='store_true', help='default to 32 operations in two projects')
    parser.add_argument('--report', type=Path, help='also write JSON here')
    args = parser.parse_args()
    total = args.attempts if args.attempts is not None else (32 if args.quick else 30000)
    if total < 1 or sys.platform != 'linux':
        parser.error('requires Linux and a positive operation count')
    binary = args.binary.resolve()
    started = time.monotonic()
    rng = random.Random(args.seed)
    counts = Counter()
    report = dict(binary=str(binary), sha256=digest(binary), kernel=platform.release(),
                  seed=args.seed, requested=total, families=args.families, fixtures=[],
                  scope='Correlated functional checks, not attack attempts or a security guarantee.')
    batch = 16 if args.quick else 1000
    try:
        for offset in range(0, total, batch):
            start = time.monotonic()
            record = {'offset': offset}
            report['fixtures'].append(record)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                project = root / 'project'
                expected, written, planned = fixture(project, range(offset, min(total, offset + batch)), args.families, rng)
                if offset == 0:
                    control = shutil.copytree(project, root / 'control')
                    before = snapshot(control)
                    (control / 'unchanged.txt').write_bytes(b'modified')
                    report['control_detected'] = differences(before, snapshot(control)) == ['unchanged.txt']
                    if not report['control_detected']:
                        raise ValueError('observer failed positive control')
                exercise(binary, root, project, expected, written, record)
                record['verified'] = planned
                counts.update(planned)
            record['seconds'] = time.monotonic() - start
        if digest(binary) != report['sha256']:
            raise RuntimeError('endpoint binary changed during campaign')
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyError) as exc:
        report['error'] = str(exc)
    report.update(seconds=time.monotonic() - started, verified=counts, verified_total=sum(counts.values()))
    output = json.dumps(report, indent=2)
    if args.report:
        args.report.write_text(output + '\n', encoding='utf8')
    print(output)
    return int('error' in report)


if __name__ == '__main__':
    sys.exit(main())
