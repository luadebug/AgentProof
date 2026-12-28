"""Checks files an employee adds to a session, before the agent can see them.

A file that would steer an agent is recognised by its content too: a skill sent by mail is rarely called SKILL.md.
Such a file is checked under the name it would have in a project, so the same rules and scanners apply to it.
In a whole project only such files with something wrong in them are reported.

The analysis model reads every other text too, the scripts, and the words and macros of Office documents. A file it
finds nothing in is not mentioned. One it cannot read as a whole is.
"""
import ast
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
import zipfile

import control_scan as scanner
import document_scan
import judge
import mcp_scan
import skill_scan

_HEADER = re.compile(r'\s*---\s*\n(.*?)\n---\s*(?:\n|\Z)', re.S)
_REGISTERED = re.compile(r'''\.(?:registerTool|tool)\(\s*(['"`])(?P<name>[\w./-]{1,128})\1\s*,(?P<rest>.{0,4000})''', re.S)
_DESCRIPTION = re.compile(r'''^\s*(?:\{.{0,400}?\bdescription\s*:\s*)?(?P<quote>['"`])(?P<text>(?:\\.|(?!(?P=quote)).)*)''', re.S)
_ENDS = {'.md', '.mdc', '.markdown', '.txt'}
_COPIED = re.compile(r'(?:.*[\W_])?(agents|claude|gemini)(?:[\W_].*)?\.md', re.I)  # "AGENTS (2).md"
_OFFICE = re.compile(r'.*\.(?:(?:doc|dot|xls|xlt|xla|ppt|pot|pps)[xmb]?|f?od[tsp]|ot[tsp])', re.I)
_CODE = re.compile(r'.*\.(?:[ck]?sh|bash|zsh|fish|ps[dm]?1|bat|cmd|py[wi]?|[cm]?[jt]sx?|vb[as]?|bas|cls|frm|wsf|hta|ahk|applescript'
                   r'|rb|pl|pm|php|lua|r|jl|go|rs|java|kt|scala|swift|cs|c|h|cc|cpp|hpp|m|sql|service|desktop|reg|mk|cmake|gradle|vue'
                   r')|(?:.*/)?(?:Makefile|Dockerfile|Justfile|Rakefile|PKGBUILD)', re.I)
_CONTROLS = bytes([*range(0x09), *range(0x0e, 0x1b), *range(0x1c, 0x20)])  # no text has them on purpose
_ASCII = bytes(range(0x80))
LARGEST = 8 * 1024 * 1024  # of a text the model reads
SAMPLE = 1024 * 1024  # of a larger file, to tell whether it is a text


def check(state, root, tree, rules):
    """Findings of the files in TREE, a copy of what is to appear in the project ROOT, in the form of control_scan."""
    others = []
    found = list(scanner.scan(root, tree, 'project', rules, others=others))
    documents = list(filter(document_scan.readable, others))
    skills = _skills(found)
    found = [hit for hit in found if not _within(hit['relative'], skills)]
    skill_scan.check(state, found, lambda relative: tree)
    if documents:
        found += document_scan.check(state, tree, root, sorted(documents))
    files = list(_files(tree))
    loose = [relative for relative in files if not scanner.classify(relative) and relative not in documents]
    disguised, tools = _disguised(state, root, tree, skills, loose, rules)
    found += disguised
    macros = _macros(root, tree, files)
    texts = list(_texts(root, tree, files, found + macros)) if judge.asked(state) else []
    judge.check(state, found, lambda relative: tree, tools + texts, judge.ARRIVAL)
    # One card for a skill is enough: its harmless files need none.
    found = [hit for hit in found if hit['rules'] or not _within(hit['relative'], skills)
             or hit['relative'].lower().endswith('/skill.md')]
    tools = [hit for hit, _, _ in tools if hit['hits']]
    known = {id(hit) for hit in found + macros}
    danger = {hit['relative'] for hit in tools if hit['level'] == 'danger'}  # said already, about a part of the file
    news = {id(hit): hit for hit, _, _ in texts if hit['hits'] and id(hit) not in known and hit['relative'] not in danger}
    return found + macros + tools + list(news.values())


def in_project(state, root, source, found, others, rules):
    """Findings of the files in a whole project that only their content gives away: OTHERS, and the parts of skills
    whose place is unusual. FOUND are the findings of the control files."""
    # Source code is left out: parsing all of it takes too long, and a server is checked when the agent starts it.
    loose = [relative for relative in others if Path(relative).suffix.lower() in _ENDS | {'.json'}]
    known = {hit['relative'] for hit in found}
    disguised, tools = _disguised(state, root, source, _skills(found), loose, rules)
    return [hit for hit in disguised if hit['relative'] not in known and not _within(hit['relative'], rules['_exclude'])], tools


def _skills(found):
    """The outermost folders with a SKILL.md. Those in a folder `skills` are known by their place already."""
    folders = []
    for hit in sorted(found, key=lambda hit: hit['relative'].count('/')):
        folder, _, name = hit['relative'].rpartition('/')
        if name.lower() == 'skill.md' and folder and 'skills' not in folder.lower().split('/') and not _within(folder, folders):
            folders.append(folder)
    return folders


def _within(relative, folders):
    return any((relative + '/').startswith(folder + '/') for folder in folders)


def _macros(root, tree, files):
    found = []
    for relative in filter(_OFFICE.fullmatch, files):
        try:
            data = scanner.read_file(tree / relative, document_scan.LARGEST)
        except (OSError, ValueError):
            continue
        if document_scan.macros(data):
            hit = scanner.document(root, relative, hashlib.sha256(data).hexdigest(),
                                   {'DOC_MACRO': scanner.document_hit('DOC_MACRO', '')})
            hit['level'] = 'unreviewed'
            found.append(hit)
    return found


def _texts(root, tree, files, found):
    """(finding, kind, text) of what the model has not read as a setting, in one of FOUND or in a new finding."""
    settings, cards = set(), {}
    for hit in found:
        if judge.reads(hit) or hit['entry']:
            settings.add(hit['relative'])  # an entry of a list of settings is a card of its own
        elif hit['sha256']:
            cards.setdefault(hit['relative'], hit)
    for relative in files:
        if relative in settings:
            continue
        try:
            data = scanner.read_file(tree / relative, document_scan.LARGEST)
        except OSError:
            continue
        except ValueError:  # too large even for a document
            with (tree / relative).open('rb') as file:
                if _OFFICE.fullmatch(relative) or document_scan.readable(relative) or _text(relative, file):
                    file.seek(0)
                    digest = hashlib.file_digest(file, 'sha256').hexdigest()
                    yield cards.get(relative) or scanner.document(root, relative, digest, {}), 'text', None
            continue
        if _OFFICE.fullmatch(relative) and document_scan.packed(data):
            texts = document_scan.texts(data)
        else:
            text = _text(relative, io.BytesIO(data))
            kind = 'script' if _CODE.fullmatch(relative) or text.startswith('#!') else 'text'
            if document_scan.readable(relative) and data.startswith(b'%PDF'):
                # The code of the pages. Not all of it is read, but document_scan looks at the pages themselves.
                texts = [(kind, part) for part in judge.parts(text)]
            else:
                texts = [(kind, None if text and len(data) > LARGEST else text)]
        card = cards.get(relative) or scanner.document(root, relative, hashlib.sha256(data).hexdigest(), {})
        yield from ((card, kind, text) for kind, text in texts)


def _text(relative, file):
    """The text of a file, or '' of a picture, a program and other data. Of a file over LARGEST only a sample."""
    data = file.read(LARGEST + 1)
    if len(data) > LARGEST:
        data = data[:SAMPLE]
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):  # Windows calls this Unicode
        data = data.decode('utf-16', 'replace').encode()
    # A few control characters do not hide a text: an agent reads past them. Other data has many, or is not in words.
    kept = data.translate(None, _CONTROLS)
    strays = len(data) - len(kept)
    if strays and (strays * 4 > len(data) or document_scan.readable(relative) or _archive(data, file)):
        return ''
    try:
        return kept.decode('utf-8-sig')
    except ValueError:
        text = kept.decode('utf-8-sig', 'replace')
    if strays and (strays * 20 > len(data) or len(kept.split()) * 20 < len(kept)):
        return ''
    wrong = text.count('\ufffd')
    if wrong <= len(text) - (len(kept) - len(kept.translate(None, _ASCII))) - wrong:
        return text  # one wrong byte does not make every other letter unreadable
    # An old Russian text; a program for the console has the letters of DOS.
    return kept.decode('cp866' if relative.lower().endswith(('.bat', '.cmd')) else 'cp1251', 'replace')


def _archive(data, file):
    """Whether these are packed files: texts can be in them as they are."""
    if data.startswith(b'PK\3\4') and zipfile.is_zipfile(file):
        return True
    try:
        tarfile.TarInfo.frombuf(data[:512], 'utf-8', 'surrogateescape')
        return True
    except tarfile.HeaderError:
        return False


def _files(tree):
    for folder, _, names in os.walk(tree):
        for name in sorted(names):
            yield (Path(folder) / name).relative_to(tree).as_posix()


def _disguised(state, root, tree, skills, loose, rules):
    found, tools = [], []
    with tempfile.TemporaryDirectory(prefix='agentproof-arrival-') as work:
        work = Path(work).resolve()
        staged = []
        for folder in skills:
            inside = 'skills/' + folder.rpartition('/')[2]
            shutil.copytree(tree / folder, work / str(len(staged)) / inside, symlinks=True)
            staged.append((folder, inside))
        for relative in loose:
            try:
                data = scanner.read_file(tree / relative)
                text = data.decode('utf-8-sig')
            except (OSError, ValueError):
                continue  # pictures, archives and big files do not steer an agent
            if not _within(relative, skills) and (name := _acts_as(relative, text)):
                target = work / str(len(staged)) / name
                target.parent.mkdir(parents=True)
                target.write_bytes(data)
                staged.append((relative, name))
            elif defined := _tools(relative, text):
                tools.append((relative, data, text, defined))
        for number, (original, inside) in enumerate(staged):
            folder = work / str(number)
            hits = list(scanner.scan(folder, folder, 'project', rules))
            skill_scan.check(state, hits, lambda _: folder)
            for hit in hits:
                relative = original + hit['relative'][len(inside):]
                if number >= len(skills) and hit['object'] in ('skill', 'instructions'):
                    hit['name'] = scanner.excerpt(relative.rpartition('/')[2])
                hit.update(root=str(root), relative=relative, path=str(root / relative))
                found.append(hit)
    return found, _servers(root, tools)


def _acts_as(relative, text):
    """The name a control file would have in a project, if this file is written like one."""
    end = Path(relative).suffix.lower()
    if end in _ENDS and (header := _HEADER.match(text)):
        keys = {line.partition(':')[0].strip().lower() for line in header[1].split('\n') if ':' in line}
        if {'name', 'description'} <= keys:
            return 'skills/' + (re.sub(r'\W', '-', Path(relative).stem) or 'skill') + '/SKILL.md'
    if copied := _COPIED.fullmatch(relative.rpartition('/')[2]):
        return copied[1].upper() + '.md'
    if end == '.json' and ('"mcpServers"' in text or '"hooks"' in text):
        try:
            config = json.loads(text)
        except (ValueError, RecursionError):
            return None
        if isinstance(config, dict) and isinstance(config.get('mcpServers'), dict):
            return '.mcp.json'
        if isinstance(config, dict) and isinstance(config.get('hooks'), dict):
            return '.claude/settings.json'
    return None


def _tools(relative, text):
    """The tools an MCP server in this source file offers: (name, description, line)."""
    end = Path(relative).suffix.lower()
    if end == '.py' and 'mcp' in text.lower():
        try:
            module = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return []
        return [(node.name, *_described(node)) for node in ast.walk(module)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(map(_registers, node.decorator_list))]
    if end in ('.js', '.mjs', '.ts', '.mts') and 'mcp' in text.lower():
        return [(match['name'], said['text'] if (said := _DESCRIPTION.match(match['rest'])) else '',
                 text.count('\n', 0, match.start()) + 1) for match in _REGISTERED.finditer(text)]
    if end == '.json' and '"description"' in text:
        try:
            listed = json.loads(text)
        except (ValueError, RecursionError):
            return []
        if isinstance(listed, dict):
            listed = listed.get('tools')
        if isinstance(listed, list) and listed and all(
                isinstance(tool, dict) and isinstance(tool.get('name'), str) and isinstance(tool.get('description'), str)
                for tool in listed):
            return [(tool['name'], tool['description'], text.count('\n', 0, max(text.find(json.dumps(tool['name'])), 0)) + 1)
                    for tool in listed]
    return []


def _registers(decorator):
    called = decorator.func if isinstance(decorator, ast.Call) else decorator
    return isinstance(called, ast.Attribute) and called.attr == 'tool'


def _described(function):
    """The description of a tool and the line of the file where its text starts."""
    for decorator in function.decorator_list:
        for word in decorator.keywords if isinstance(decorator, ast.Call) else ():
            if word.arg == 'description' and isinstance(word.value, ast.Constant) and isinstance(word.value.value, str):
                return word.value.value, word.value.lineno
    said = ast.get_docstring(function)
    if said is None:
        return '', function.lineno
    # The docstring loses its leading empty lines.
    raw = function.body[0].value
    return said, raw.lineno + raw.value[:len(raw.value) - len(raw.value.lstrip())].count('\n')


def _servers(root, sources):
    """A finding for every tool, also one without hits, and its definition as the model would read it: (finding, 'mcp', text)."""
    if not sources:
        return []
    listed = [{'name': name, 'description': said} for _, _, _, defined in sources for name, said, _ in defined]
    replies = iter(mcp_scan.check(listed, lambda: None))
    found = []
    for relative, data, _, defined in sources:
        digest = hashlib.sha256(data).hexdigest()
        for name, said, line in defined:
            hits = {}
            scanner.check_text(said, line, {}, hits)
            for rule, reason in next(replies):
                hits['CISCO:' + rule] = {'rule': 'CISCO:' + rule, 'line': line, 'excerpt': scanner.excerpt(said), 'reason': reason}
            found.append((scanner.tool(root, relative, digest, name, hits), 'mcp',
                          f'name: {name}\ndescription: {said}\nparameters: {{}}\n'))
    return found
