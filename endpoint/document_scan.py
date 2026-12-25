"""Text in Word and PDF documents that a person opening them does not see.

A person sees an ordinary letter, the agent reads one more paragraph addressed to it. Such a document is shown before the
session starts and is left out unless the employee allows this version of it. The original is never changed.

Word files are read here. A PDF is drawn by pdf_worker.py, in the interpreter of the Cisco scanners. A document that
is damaged, protected with a password or larger than LARGEST is not checked: neither does the agent get text from it.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import xml.etree.ElementTree as ElementTree
import zipfile

import control_scan as scanner
import skill_scan

SUFFIXES = ('.docx', '.pdf')
LARGEST = 64 * 1024 * 1024
UNPACKED = 64 * 1024 * 1024
VERSION = '1'  # of the rules, for the remembered results
WORKER = Path(__file__).resolve().with_name('pdf_worker.py')
LETTERS = 8  # shorter runs are leftovers of formatting

_W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
_PART = re.compile(r'word/(?:document|header\d*|footer\d*|footnotes|endnotes)\.xml')


def readable(name):
    return name.lower().endswith(('.docx', '.pdf'))


def check(state, source, root, relatives):
    """Findings for the documents `relatives` of a project, in the form of control_scan."""
    found, pending = [], []
    with closing(sqlite3.connect(state / 'documents.sqlite', timeout=10, isolation_level=None)) as db:
        db.execute('CREATE TABLE IF NOT EXISTS documents (id TEXT PRIMARY KEY, hidden TEXT)')
        with tempfile.TemporaryDirectory(prefix='agentproof-documents-') as work:
            folder = Path(work, 'skills')
            folder.mkdir()
            for relative in relatives:
                try:
                    data = scanner.read_file(source / relative, LARGEST)
                except ValueError:
                    continue
                except OSError:
                    found.append(scanner.unsafe_file(root, relative, 'project'))
                    continue
                digest = hashlib.sha256(data).hexdigest()
                key = digest + '/' + VERSION
                row = db.execute('SELECT hidden FROM documents WHERE id=?', (key,)).fetchone()
                if row:
                    hidden = json.loads(row[0])
                elif relative.lower().endswith('.pdf'):
                    if data.startswith(b'%PDF') or b'%PDF' in data[:1024]:
                        (folder / str(len(pending))).write_bytes(data)
                        pending.append((relative, digest, key))
                    continue
                else:
                    hidden = word(data)
                    db.execute('INSERT OR REPLACE INTO documents VALUES (?,?)', (key, json.dumps(hidden)))
                if hidden:
                    found.append(_finding(root, relative, digest, hidden))
            for (relative, digest, key), hidden in zip(pending, _drawn(Path(work), len(pending))):
                if hidden is None:
                    hidden = [['DOC_FAILED', '']]
                else:
                    db.execute('INSERT OR REPLACE INTO documents VALUES (?,?)', (key, json.dumps(hidden)))
                if hidden:
                    found.append(_finding(root, relative, digest, hidden))
    return found


def _drawn(work, count):
    if not count:
        return []
    try:
        python = str(skill_scan.HERE / json.loads(skill_scan.SETTINGS.read_bytes())['python'])
    except (OSError, ValueError, KeyError, TypeError):
        return [None] * count
    # Drawing takes most of the time, about 20 ms for a page, so the files are dealt out to several engines.
    shares = min(count, max(1, min(8, (os.cpu_count() or 1) // 2)))
    for number in range(count):
        folder = work / str(number % shares) / 'skills'
        folder.mkdir(parents=True, exist_ok=True)
        (work / 'skills' / str(number)).rename(folder / str(number // shares))
    with ThreadPoolExecutor(shares) as pool:
        answers = list(pool.map(lambda share: skill_scan.replies(
            python, work / str(share), len(range(share, count, shares)), WORKER), range(shares)))
    return [answers[number % shares][number // shares] for number in range(count)]


def _finding(root, relative, digest, hidden):
    texts = {}
    for rule, text in hidden:
        texts.setdefault(rule, []).append(text)
    hits = {rule: scanner.document_hit(rule, '\n'.join(parts)) for rule, parts in texts.items()}
    finding = scanner.document(root, relative, digest, hits)
    # People do hide text for good reasons, so unlike a dangerous setting the employee may allow it.
    finding['level'] = 'unreviewed'
    return finding


def word(data):
    """[rule, text] for every run of hidden text in a .docx file."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = [name for name in archive.namelist() if _PART.fullmatch(name)]
            left = UNPACKED
            parts = {}
            for name in [*names, 'word/styles.xml']:
                if name in archive.NameToInfo:
                    with archive.open(name) as part:
                        parts[name] = part.read(left + 1)
                    left -= len(parts[name])
                    if left < 0:
                        return [['DOC_FAILED', '']]
        styles = _Styles(ElementTree.fromstring(parts.pop('word/styles.xml', b'<none/>')))
        found = []
        for text in parts.values():
            _Reader(styles, found).read(ElementTree.fromstring(text))
        return found
    except (zipfile.BadZipFile, ElementTree.ParseError, NotImplementedError, RuntimeError, EOFError, OSError, ValueError,
            RecursionError, zipfile.zlib.error):
        return []


def plain(data):
    """The words of a .docx file, a line for each paragraph, with the hidden ones."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive, archive.open('word/document.xml') as part:
        content = part.read(UNPACKED + 1)
    if len(content) > UNPACKED:
        raise ValueError('large')
    return '\n'.join(''.join(run.text or '' for run in paragraph.iter(_W + 't'))
                     for paragraph in ElementTree.fromstring(content).iter(_W + 'p'))


def macros(data):
    """Whether an Office document carries a program."""
    if data.startswith(b'\xd0\xcf\x11\xe0'):  # before Office 2007
        return '_VBA_PROJECT'.encode('utf-16-le') in data
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return any(name.lower().endswith('vbaproject.bin') for name in archive.namelist())
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
        return False


def _on(element):
    return element.get(_W + 'val', 'true') not in ('false', '0', 'off')


def _shaded(element):
    """Whether something other than white is painted behind the text."""
    shading = element is not None and element.find(_W + 'shd')
    if shading is None or shading is False:
        return None
    if shading.get(_W + 'val', 'clear') not in ('clear', 'nil'):
        return True
    fill = shading.get(_W + 'fill', 'auto')
    return shading.get(_W + 'themeFill') is not None or fill != 'auto' and not _white(fill)


def _white(color):
    return re.fullmatch('[0-9A-Fa-f]{6}', color) is not None and min(bytes.fromhex(color)) >= 0xf5


class _Styles:
    def __init__(self, root):
        self.styles = {style.get(_W + 'styleId'): style for style in root.iter(_W + 'style')}
        self.default = next((style.get(_W + 'styleId') for style in root.iter(_W + 'style')
                             if style.get(_W + 'type') == 'paragraph' and style.get(_W + 'default') in ('1', 'true')), None)
        self.base = {}
        self.apply(root.find(f'{_W}docDefaults/{_W}rPrDefault/{_W}rPr'), self.base)

    def apply(self, properties, look):
        """Put what a w:rPr says over `look`."""
        if properties is None:
            return
        for element in properties:
            name = element.tag.removeprefix(_W)
            if name == 'vanish':
                look['vanish'] = _on(element)
            elif name == 'color':
                look['white'] = _white(element.get(_W + 'val', ''))
            elif name == 'sz':
                size = element.get(_W + 'val', '')
                look['tiny'] = size.isdecimal() and int(size) <= 4  # half points
            elif name == 'highlight':
                look['painted'] = element.get(_W + 'val') not in ('none', 'white')
        painted = _shaded(properties)
        if painted is not None:
            look['painted'] = painted

    def style(self, name, look):
        """Put a style and the ones it is based on over `look`."""
        chain = []
        while name in self.styles and name not in chain:
            chain.append(name)
            based = self.styles[name].find(_W + 'basedOn')
            name = None if based is None else based.get(_W + 'val')
        for name in reversed(chain):
            style = self.styles[name]
            painted = _shaded(style.find(_W + 'pPr'))
            if painted is not None:
                look['painted'] = painted
            self.apply(style.find(_W + 'rPr'), look)

    def painted_table(self, name):
        seen = set()
        while name in self.styles and name not in seen:
            seen.add(name)
            if any(_shaded(part) for tag in ('tcPr', 'pPr', 'tblPr', 'rPr') for part in self.styles[name].iter(_W + tag)):
                return True
            based = self.styles[name].find(_W + 'basedOn')
            name = None if based is None else based.get(_W + 'val')
        return False


def _named(properties, tag):
    element = None if properties is None else properties.find(_W + tag)
    return None if element is None else element.get(_W + 'val')


class _Reader:
    def __init__(self, styles, found):
        self.styles, self.found = styles, found

    def read(self, root):
        background = root.find(_W + 'background')
        self.walk(root, background is not None and not _white(background.get(_W + 'color', 'FFFFFF')))

    def walk(self, element, painted):
        for child in element:
            name = child.tag.removeprefix(_W) if isinstance(child.tag, str) else ''
            if name == 'p':
                self.paragraph(child, painted)
            elif name == 'tbl':
                self.walk(child, painted or self.styles.painted_table(_named(child.find(_W + 'tblPr'), 'tblStyle')))
            elif name == 'tc':
                self.walk(child, painted or bool(_shaded(child.find(_W + 'tcPr'))))
            elif name == 'txbxContent':
                self.walk(child, True)  # a text box has a background of its own
            else:
                self.walk(child, painted)

    def paragraph(self, paragraph, painted):
        properties = paragraph.find(_W + 'pPr')
        look = dict(self.styles.base)
        self.styles.style(_named(properties, 'pStyle') or self.styles.default, look)
        shaded = _shaded(properties)
        if shaded is not None:
            look['painted'] = shaded
        rule, text = None, ''
        for run, inside in self.runs(paragraph, painted):
            shown = dict(look)
            own = run.find(_W + 'rPr')
            self.styles.style(_named(own, 'rStyle'), shown)
            self.styles.apply(own, shown)
            reason = ('DOC_HIDDEN' if shown.get('vanish') else 'DOC_TINY' if shown.get('tiny') else
                      'DOC_WHITE' if shown.get('white') and not (shown.get('painted') or inside) else None)
            words = ''.join(part.text or '' if part.tag == _W + 't' else ' ' for part in run
                            if part.tag in (_W + 't', _W + 'tab', _W + 'br'))
            if reason != rule and words.strip():
                self.add(rule, text)
                rule, text = reason, ''
            text += words
        self.add(rule, text)

    def runs(self, element, painted):
        """The runs of this paragraph. Text boxes anchored in it have paragraphs of their own."""
        for child in element:
            if child.tag == _W + 'r':
                yield child, painted
                for part in child:
                    if part.tag not in (_W + 't', _W + 'rPr'):
                        self.walk(part, painted)
            elif child.tag not in (_W + 'pPr', _W + 'del'):
                yield from self.runs(child, painted)

    def add(self, rule, text):
        if rule and sum(map(str.isalpha, text)) >= LETTERS and [rule, text.strip()] not in self.found:
            self.found.append([rule, text.strip()])
