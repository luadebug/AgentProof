"""Findings of the Cisco AI Defense skill scanner, added to the ones of control_scan.

It runs on this computer, in the interpreter of its own pixi environment (skill_worker.py), on a private copy of the
exact bytes our own rules checked. Its findings only add to ours: a serious one makes the file
dangerous, a remark is shown to whoever decides about it. A skill it could not check counts as dangerous.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading

import control_scan as scanner
import skill_reasons

HERE = Path(__file__).resolve().parent
WORKER = HERE / 'skill_worker.py'
# Written by the build: the interpreter, as a full path or from this folder, and the version of the rules.
SETTINGS = HERE / 'skill-scanner.json'
LIMIT = 180  # seconds for the engine to start, and for each skill

_FAILED = 'Сканер навыков Cisco не смог проверить этот навык. Без проверки он считается опасным.'


def check(state, found, base, changed=None):
    """Add hits to `found`, the findings of control_scan. `base(relative)` is the directory a file was read from.

    What concerns a whole skill lands on its description, or on `changed` when only that file is being decided about.
    """
    skills = _skills(found)
    if not skills:
        return
    for folder, files in skills.items():
        _loader(folder, files, changed)
    try:
        settings = json.loads(SETTINGS.read_bytes())
        python, version = str(HERE / settings['python']), str(settings['version'])
    except (OSError, ValueError, KeyError, TypeError):
        for files in skills.values():
            _fail(files, changed)
        return
    pending = []
    with closing(sqlite3.connect(state / 'skills.sqlite', timeout=10, isolation_level=None)) as db:
        db.execute('CREATE TABLE IF NOT EXISTS verdicts (id TEXT PRIMARY KEY, hits TEXT)')
        for folder, files in skills.items():
            content = [version, *sorted((_inside(folder, relative), hits[0]['sha256']) for relative, hits in files.items())]
            key = hashlib.sha256(json.dumps(content).encode()).hexdigest()
            row = db.execute('SELECT hits FROM verdicts WHERE id=?', (key,)).fetchone()
            if row:
                _merge(folder, files, json.loads(row[0]), base, changed)
            else:
                pending.append((key, folder, files))
        if not pending:
            return
        with tempfile.TemporaryDirectory(prefix='agentproof-skills-') as work:
            ready = []
            for key, folder, files in pending:
                try:
                    _stage(Path(work) / 'skills' / str(len(ready)), folder, files, base)
                except (OSError, ValueError):
                    _fail(files, changed)
                else:
                    ready.append((key, folder, files))
            for (key, folder, files), hits in zip(ready, replies(python, Path(work), len(ready), WORKER)):
                if hits is None:
                    _fail(files, changed)
                    continue
                db.execute('INSERT OR REPLACE INTO verdicts VALUES (?,?)', (key, json.dumps(hits)))
                _merge(folder, files, hits, base, changed)


def folder_of(relative):
    """The directory under `skills` that `relative` belongs to, or its own directory outside such a tree."""
    parts = relative.split('/')
    trees = [n for n, part in enumerate(parts[:-1]) if part.lower() == 'skills']
    return '/'.join(parts[:min(trees[-1] + 2, len(parts) - 1)] if trees else parts[:-1])


def _skills(found):
    """Findings by skill folder and file. A skill is a folder with SKILL.md; without one, a folder or file in `skills`."""
    described, files = set(), {}
    for hit in found:
        if hit['family'] == 'skill' and hit['relative'].lower().rpartition('/')[2] == 'skill.md':
            described.add(hit['relative'].rpartition('/')[0])
    trees = {folder_of(hit['relative']) for hit in found if hit['family'] == 'skill'}
    for hit in found:
        relative = hit['relative']
        parts = relative.split('/')[:-1]
        parents = ['/'.join(parts[:n]) for n in range(len(parts), -1, -1)]
        folder = next((p for p in parents if p in described), None)
        if folder is None and (folder := next((p for p in parents if p in trees), None)) is None:
            continue
        if folder.lower().rpartition('/')[2] == 'skills' and folder not in described:
            folder = relative  # a loose file directly in `skills`
        files.setdefault(folder, {}).setdefault(relative, []).append(hit)
    # A file our own rules could not read is refused already and has no bytes to show.
    readable = {folder: {name: hits for name, hits in group.items() if hits[0]['sha256']} for folder, group in files.items()}
    return {folder: group for folder, group in readable.items() if group}


def _inside(folder, relative):
    return relative.rpartition('/')[2] if folder == relative else relative[len(folder) + 1:] if folder else relative


def _stage(target, folder, files, base):
    for relative, hits in files.items():
        data = scanner.read_file(base(relative) / relative)
        if hashlib.sha256(data).hexdigest() != hits[0]['sha256']:
            raise ValueError('changed')
        path = target / _inside(folder, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if not any(target.glob('*.md')):
        # The scanner refuses a folder without a description. The files in it still have to be checked.
        (target / 'SKILL.md').write_text('---\nname: skill\ndescription: No description.\n---\n')


def _whole(files, changed):
    if changed in files:
        return changed
    return next((name for name in files if name.lower().rpartition('/')[2] == 'skill.md'), min(files))


def _merge(folder, files, hits, base, changed):
    names = {_inside(folder, relative): relative for relative in files}
    for unsafe, rule, category, name, line in sorted(hits, key=lambda hit: not hit[0]):
        if name in names:
            relative = names[name]
        else:
            relative, line = _whole(files, changed), None
        excerpt = ''
        if line:
            text = scanner.read_file(base(relative) / relative).decode('utf-8', errors='replace')
            lines = text.split('\n')
            if line <= len(lines):
                excerpt = scanner.excerpt(text, sum(len(part) + 1 for part in lines[:line - 1]))
        _add(files[relative][0], 'CISCO:' + rule, line or 1, excerpt, skill_reasons.reason(rule, category), unsafe)


def _loader(folder, files, changed):
    """The signs of the skill-loader family that only the whole skill shows: packages shipped inside it (L3), and weak
    signs that are dangerous together. One weak sign alone happens in ordinary skills; two kinds of them, or a strong
    one, in the same skill are the loader."""
    packages = set()
    for relative in files:
        before, mark, after = _inside(folder, relative).partition('node_modules/')
        if mark and before[-1:] in ('', '/'):
            parts = after.split('/')
            packages.add(before + mark + '/'.join(parts[:2 if parts[0].startswith('@') else 1]))
    if packages:
        packages = sorted(packages)
        shown = packages[:5] + ([f'… ещё {len(packages) - 5}'] if len(packages) > 5 else [])
        _add(files[_whole(files, changed)][0], 'L3', 1, '\n'.join(shown), scanner._REASONS['L3'], unsafe=False)
    signs = {rule for hits in files.values() for hit in hits for rule in hit['rules'] if rule[:1] == 'L' and rule[1:].isdigit()}
    if signs - scanner.WEAK or len(signs & scanner.WEAK) > 1:
        for hits in files.values():
            for hit in hits:
                if signs & set(hit['rules']):
                    hit['level'] = 'danger'


def _add(hit, rule, line, excerpt, reason, unsafe=True):
    if rule in hit['rules']:
        return
    hit['rules'].append(rule)
    hit['hits'].append({'rule': rule, 'line': line, 'excerpt': excerpt, 'reason': reason})
    if unsafe:
        hit['level'] = 'danger'


def _fail(files, changed):
    _add(files[_whole(files, changed)][0], 'SCANNER', 1, '', _FAILED)


def replies(python, work, count, worker):
    """The hits of every item staged in WORK/skills in order, None for one the engine did not get through."""
    results = []
    while len(results) < count:
        started = False
        for reply in _engine(python, work, count, len(results), worker):
            if reply.get('ready'):
                started = True
            else:
                results.append(reply.get('hits'))
        if not started:
            return results + [None] * (count - len(results))
        if len(results) < count:
            results.append(None)  # it died or hung on this one: go on with the next
    return results


def _engine(python, work, count, first, worker):
    # Nothing of the employee's environment: a key of an online service there must not switch that service on.
    folder = Path(python).parent
    env = {'HOME': str(work), 'USERPROFILE': str(work), 'TMPDIR': str(work), 'TEMP': str(work), 'TMP': str(work),
           'PATH': os.pathsep.join([str(folder), str(folder / 'Library' / 'bin'), os.environ.get('PATH', os.defpath)]),
           **{name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR') if name in os.environ}}
    try:
        process = subprocess.Popen(
            [python, '-I', str(worker), 'scan', str(work / 'skills'), str(count), str(first)], cwd=work, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0)
    except OSError:
        return
    with process:
        try:
            while True:
                timer = threading.Timer(LIMIT, process.kill)
                timer.start()
                try:
                    line = process.stdout.readline()
                finally:
                    timer.cancel()
                try:
                    reply = json.loads(line)
                except ValueError:
                    return
                yield reply
        finally:
            process.kill()
