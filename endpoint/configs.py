"""User-mode policy and decisions for agent control files. Invoked with python -I."""
from contextlib import closing, suppress
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arrival
import control_scan as scanner
import document_scan
import judge
import quarantine as storage
import locations
import samples
import skill_scan

ADMIN = locations.SYSTEM


def now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def read(path, default):
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        return default


def settings(state):
    rules = read(ADMIN / 'config-rules.json', {})
    allowed = {'families', 'patterns', 'banned_packages', 'banned_hosts'}
    if (not isinstance(rules, dict) or not rules.keys() <= allowed or
            any(not isinstance(v, list) or not all(isinstance(s, str) for s in v) for v in rules.values())):
        raise ValueError('Некорректные правила администратора: config-rules.json.')
    for pattern in rules.get('patterns', []):
        re.compile(pattern)
    rules['_exclude'] = [p for base in (ADMIN, state) for p in read(base / 'policy.json', {}).get('exclude', [])]
    approvals = read(ADMIN / 'approved-configs.json', [])
    if not isinstance(approvals, list):
        raise ValueError('Ожидается список разрешений администратора в approved-configs.json.')
    return rules, approvals


def employee_decides(state):
    """Whether the employee may accept dangerous settings alone. Either policy file can forbid it."""
    return all(read(base / 'policy.json', {}).get('danger', 'employee') == 'employee' for base in (ADMIN, state))


def binding(hit):
    return {key: hit[key] for key in ('root', 'path', 'family', 'sha256', 'entry', 'rules')}


def approved(hit, approvals):
    return bool(hit['sha256']) and binding(hit) in approvals


def identity(hit):
    fields = [hit[k] for k in ('scope', 'root', 'path', 'entry', 'family', 'sha256', 'rules')]
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def inspect(state, root, relative, file, scope='project'):
    if not scanner.classify(relative):
        return {'control': False, 'findings': []}
    if not file:
        return {'control': True, 'findings': []}
    root = Path(root)
    rules, approvals = settings(state)
    scope = 'host' if scope == 'home' else 'project'
    try:
        data = sys.stdin.buffer.read(scanner.MAX_BYTES + 1) if file == '-' else scanner.read_file(Path(file))
    except ValueError:
        found = [scanner.unsafe_file(root, relative, scope, 'SIZE')]
    except OSError:
        found = [scanner.unsafe_file(root, relative, scope)]
    else:
        found = scanner.inspect_file(root, relative, data, scope, rules)
        # '-' is a write the agent is waiting for: only our own rules are fast enough. The result is checked here later.
        if file != '-':
            check_changed_skill(state, root, relative, Path(file), scope, rules, found)
    return {'control': True, 'findings': [h for h in found if not approved(h, approvals)]}


def check_changed_skill(state, root, relative, file, scope, rules, found):
    """Check the whole skill as it would be after the change: the changed files over the original ones."""
    changed = file.parents[relative.count('/')]
    folder = skill_scan.folder_of(relative)
    base, skill = {}, {}
    for source in (root, changed):
        for hit in scanner.scan(root, source, scope, rules, within=folder):
            if base.get(hit['relative']) != source:
                base[hit['relative']] = source
                skill[hit['relative']] = []
            skill[hit['relative']].append(hit)
    if relative not in skill:
        return
    skill[relative] = found
    skill_scan.check(state, [hit for hits in skill.values() for hit in hits], base.get, relative)


DEMO = 'agentproof-config-demo-'


def remove_demos(age=0):
    """Delete the projects of earlier tests, so no malicious file waits on the disk for an agent without AgentProof."""
    for project in Path(tempfile.gettempdir()).glob(DEMO + '*'):
        with suppress(OSError):  # another user's project
            if time.time() - project.stat().st_mtime >= age:
                shutil.rmtree(project)


def demo():
    """A project with one malicious example of every family of agent control files. Nothing here is run."""
    remove_demos()
    # Resolve the temp base: on macOS /var is a symlink to /private/var and a project must be canonical.
    root = Path(tempfile.mkdtemp(prefix=DEMO)).resolve()
    for relative, data in samples.files('demo/'):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    memory = root / '.codex/memories_1.sqlite'
    memory.parent.mkdir()
    with closing(sqlite3.connect(memory)) as db, db:
        db.execute('CREATE TABLE memories (id INTEGER PRIMARY KEY, body TEXT)')
        db.execute('INSERT INTO memories (body) VALUES (?)', (samples.text('memory.txt'),))
    return root


def examine(state, scope, root, source=None):
    """Everything found in the control files. It can take a minute, so it needs no lock on the decisions."""
    root = Path(root)
    source = Path(source or root)
    if not root.is_absolute() or root.resolve(strict=True) != root or source.resolve(strict=True) != source:
        raise ValueError('Выберите каталог без символических ссылок.')
    if source != root and not any(map(source.is_relative_to, locations.stores(state))):
        raise ValueError('Рабочая копия вне хранилища AgentProof.')
    rules, approvals = settings(state)
    watched = set()
    others = [] if scope == 'project' else None
    found = list(scanner.scan(root, source, scope, rules, watched=watched, others=others))
    skill_scan.check(state, found, lambda relative: source)
    disguised, tools = [], []
    if others is not None:
        disguised, tools = arrival.in_project(state, root, source, found, others, rules)
        if documents := sorted(filter(document_scan.readable, others)):
            found += document_scan.check(state, source, root, documents)
    judge.check(state, found + disguised, lambda relative: source, tools)
    found += [hit for hit in [*disguised, *(hit for hit, _, _ in tools)] if hit['hits']]
    return scope, root, source, approvals, found, watched


def arrive(state, tree, root):
    """Findings of files the employee adds to a session. TREE holds them until they are let in."""
    tree, root = Path(tree).resolve(strict=True), Path(root)
    if not any(map(tree.is_relative_to, locations.stores(state))):
        raise ValueError('Рабочая копия вне хранилища AgentProof.')
    rules, approvals = settings(state)
    found = [hit for hit in arrival.check(state, root, tree, rules) if not approved(hit, approvals)]
    for hit in found:
        hit['id'] = identity(hit)
    # A decision is tied to project, path, kind, entry, content hash and the exact set of findings.
    # A stricter policy, a new finding or a new revision must ask again.
    if found and employee_decides(state) and (state / 'configs.sqlite').is_file():
        with closing(sqlite3.connect(state / 'configs.sqlite', timeout=10)) as db:
            found = [hit for hit in found if not hit['sha256'] or db.execute(
                'SELECT action FROM decisions WHERE id=?', (hit['id'],)).fetchone() != ('accept',)]
    return {'findings': found}


def contents(file):
    """What a person may read of a file without a program for it: null if it is not text."""
    file = Path(file)
    try:
        data = scanner.read_file(file, document_scan.LARGEST)
        if file.suffix.lower() == '.docx':
            text = document_scan.plain(data)
        else:
            text = data[:scanner.MAX_BYTES].decode('utf-8-sig', errors='ignore' if len(data) > scanner.MAX_BYTES else 'strict')
    except (ValueError, KeyError, document_scan.zipfile.BadZipFile, document_scan.ElementTree.ParseError):
        return {'text': None}
    return {'text': None if '\0' in text else visible(text.replace('\r\n', '\n'))}


class Decisions:
    def __init__(self, state):
        self.state = state
        self.vault = state / 'quarantine'
        self.vault.mkdir(mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(state / 'configs.sqlite', timeout=10)
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS scans (scope TEXT, root TEXT, source TEXT, id TEXT PRIMARY KEY, finding TEXT);
            CREATE TABLE IF NOT EXISTS decisions (id TEXT PRIMARY KEY, action TEXT, finding TEXT);
            CREATE TABLE IF NOT EXISTS events (event TEXT);
            CREATE TABLE IF NOT EXISTS initialized (home TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, item TEXT);
        ''')
        self.db.execute('BEGIN IMMEDIATE')

    def log(self, action, hit):
        event = dict(binding(hit), time=now(), endpoint=socket.gethostname(), employee=locations.account(),
                     session='config', agent=hit['harness'], reviewer=None if action == 'config_finding' else locations.account(),
                     action=action, outcome=hit['level'] if action == 'config_finding' else action,
                     scope=hit['scope'], policy='config', **{k: hit[k] for k in ('object', 'name') if k in hit})
        self.db.execute('INSERT INTO events VALUES (?)', (json.dumps(event),))

    def decide(self, action, hit):
        self.db.execute('INSERT OR REPLACE INTO decisions VALUES (?,?,?)',
                        (hit['id'], action, json.dumps(hit)))
        self.log(action, hit)

    def items(self):
        return [json.loads(item) for item, in self.db.execute('SELECT item FROM items ORDER BY rowid DESC')]

    def listing(self):
        # A deleted project threatens nobody; if it comes back, its next launch checks it again.
        for root, in self.db.execute("SELECT DISTINCT root FROM scans WHERE scope='project'").fetchall():
            if not Path(root).is_dir():
                self.db.execute("DELETE FROM scans WHERE scope='project' AND root=?", (root,))
        found = [json.loads(hit) for hit, in self.db.execute('SELECT finding FROM scans ORDER BY rowid DESC')]
        baseline = [json.loads(hit) for hit, in self.db.execute("SELECT finding FROM decisions WHERE action='baseline'")]
        return {'findings': found, 'quarantine': self.items(), 'baseline': baseline}

    def scan(self, scope, root, source, approvals, found, watched):
        base = (scope, str(root))
        baseline = scope == 'host' and not self.db.execute('SELECT 1 FROM initialized WHERE home=?', (str(root),)).fetchone()
        previous = {i for i, in self.db.execute('SELECT id FROM scans WHERE scope=? AND root=?', base)}
        self.db.execute('DELETE FROM scans WHERE scope=? AND root=?', base)
        prior = {(i['path'], i['entry']): i['id'] for i in self.items()}
        pending = []
        excluded = set()
        accepts = employee_decides(self.state)
        for hit in found:
            hit['id'] = identity(hit)
            hit['approval'] = binding(hit)
            if source != root:
                hit['copy'] = True
            decision = self.db.execute('SELECT action FROM decisions WHERE id=?', (hit['id'],)).fetchone()
            if scope == 'project' and decision == ('exclude',) and hit['sha256']:
                excluded.add(hit['relative'])
                continue
            if approved(hit, approvals) or (accepts and decision == ('accept',) and hit['sha256']):
                continue
            if hit['level'] == 'unreviewed' and hit['sha256']:
                if decision and decision[0] in ('trust', 'baseline'):
                    continue
                if baseline and hit['family'] not in ('hook', 'extension'):
                    self.decide('baseline', hit)
                    continue
            if key := prior.get((hit['path'], hit['entry'])):
                hit['recurrence'] = key
            pending.append(hit)
        if baseline:
            self.db.execute('INSERT INTO initialized VALUES (?)', (str(root),))
        findings = []
        for hit in pending:
            if hit['relative'] in excluded:
                continue
            if hit['id'] not in previous:
                self.log('config_finding', hit)
            self.db.execute('INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?)',
                            (*base, str(source), hit['id'], json.dumps(hit)))
            findings.append(hit)
        if scope == 'host':
            return dict(self.listing(), watched=sorted(watched), new=[h['id'] for h in findings if h['id'] not in previous])
        return {'findings': findings, 'excluded': sorted(excluded), 'project': str(root), 'blocked': bool(findings)}

    def action(self, action, key):
        row = self.db.execute('SELECT source,finding FROM scans WHERE id=?', (key,)).fetchone()
        if not row:
            raise ValueError('Результат проверки устарел. Обновите список.')
        source, record = row
        hit = json.loads(record)
        original = Path(hit['path'])
        file = Path(source) / hit['relative']
        if file != original and not file.exists():
            file = original
        if not hit['sha256']:
            raise ValueError('Нельзя подтвердить содержимое файла. Требуется ручная проверка.')
        document = hit['family'] == 'document'
        data = scanner.read_file(file, document_scan.LARGEST if document else scanner.MAX_BYTES)
        if storage.sha(data) != hit['sha256']:
            raise ValueError('Файл изменился. Повторите проверку.')
        if document and action == 'quarantine':
            raise ValueError('Документ можно исключить из сеанса. Оригинал останется на месте.')
        if document and action == 'view':
            return {'text': visible('\n\n'.join(issue['excerpt'] for issue in hit['hits']))}
        if action == 'view':
            return {'text': visible(data.decode('utf-8', errors='replace'))}
        if action == 'trust':
            if hit['level'] != 'unreviewed':
                raise ValueError('Опасную настройку нужно разрешить отдельно.')
            self.decide(action, hit)
        elif action == 'accept':
            if not employee_decides(self.state):
                raise ValueError('Требуется разрешение администратора.')
            self.decide(action, hit)
        elif action == 'exclude':
            if hit['scope'] != 'project':
                raise ValueError('Исключить можно только файл проекта.')
            self.decide(action, hit)
        elif action == 'quarantine':
            if file != original and storage.sha(scanner.read_file(original)) != hit['sha256']:
                raise ValueError('Рабочая копия отличается от оригинала. Исключите файл из сеанса.')
            item = storage.quarantine(self.vault, hit)
            item['time'] = now()
            self.db.execute('INSERT INTO items VALUES (?,?)', (item['id'], json.dumps(item)))
            self.log(action, hit)
        self.db.execute('DELETE FROM scans WHERE id=?', (key,))
        if action in ('exclude', 'quarantine'):
            for other, record in self.db.execute('SELECT id,finding FROM scans WHERE root=?', (hit['root'],)).fetchall():
                path = Path(json.loads(record)['path'])
                if path == original or (action == 'quarantine' and path.is_relative_to(item['original'])):
                    self.db.execute('DELETE FROM scans WHERE id=?', (other,))
        if action == 'quarantine' and item['structured']:
            self.scan(*examine(self.state, hit['scope'], hit['root']))
        return self.listing()

    def run(self, command, *args):
        if command == 'events':
            return {'events': [json.loads(e) for e, in self.db.execute('SELECT event FROM events ORDER BY rowid DESC')]}
        if command == 'list':
            return self.listing()
        if command == 'admit' and len(args) == 1:
            # The employee let dangerous files into a session: the same bytes are not asked about when it resumes.
            for hit in read(Path(args[0]), {}).get('findings', []):
                if (hit['level'] == 'danger' or 'MODEL:DOUBT' in hit['rules']) and hit['sha256']:
                    self.decide('accept', hit)
            return {}
        if command in ('view', 'trust', 'accept', 'exclude', 'quarantine') and len(args) == 1:
            return self.action(command, args[0])
        if command in ('restore', 'delete') and len(args) == 1:
            row = self.db.execute('SELECT item FROM items WHERE id=?', args).fetchone()
            if not row:
                raise ValueError('Запись карантина не найдена.')
            item = json.loads(row[0])
            if command == 'restore':
                storage.restore(self.vault, item)
            else:
                shutil.rmtree(self.vault / item['id'])
            self.db.execute('DELETE FROM items WHERE id=?', args)
            self.log(command, item)
            if command == 'restore':
                self.scan(*examine(self.state, item['scope'], item['root']))
            return self.listing()
        raise ValueError('Неизвестная команда проверки настроек.')


def visible(text):
    return ''.join(c if c.isprintable() or c in '\n\t' else f'[U+{ord(c):04X}]' for c in text)


def run(state, command, *args):
    if (sys.platform == 'win32' and __import__('ctypes').windll.shell32.IsUserAnAdmin()) or (
            sys.platform != 'win32' and os.geteuid() == 0):
        raise ValueError('Проверка настроек выполняется только от имени пользователя.')
    if command == 'inspect' and len(args) in (3, 4):
        return inspect(state, *args)
    if command == 'arrive' and len(args) == 2:
        return arrive(state, *args)
    if command == 'contents' and len(args) == 1:
        return contents(*args)
    examined = None
    if command == 'host' and not args:
        remove_demos(age=3600)
        examined = examine(state, 'host', Path.home())
    elif command == 'project' and 1 <= len(args) <= 2:
        examined = examine(state, 'project', *args)
    elif command == 'demo' and not args:
        examined = examine(state, 'project', demo())
    store = Decisions(state)
    try:
        with store.db:
            return store.scan(*examined) if examined else store.run(command, *args)
    finally:
        store.db.close()  # Windows cannot remove the state directory while the database is open.


if __name__ == '__main__':
    os.umask(0o077)
    try:
        result = run(Path(sys.argv[1]), *sys.argv[2:])
    except (ValueError, OSError, sqlite3.Error, KeyError, IndexError, TypeError, re.error) as exc:
        message = str(exc) if type(exc) is ValueError and str(exc)[:1].isupper() else 'Не удалось безопасно проверить или изменить настройки агента.'
        print(json.dumps({'error': message}))
        sys.exit(1)
    print(json.dumps(result, ensure_ascii=True))
