"""Text in Word and PDF documents that a person opening them does not see.

A person sees an ordinary letter, the agent reads one more paragraph addressed to it. Such a document is shown before the
session starts and is left out unless the employee allows this version of it. The original is never changed.

Word files are read here. A PDF is drawn by pdf_worker.py, in the interpreter of the Cisco scanners. A Word file that is
damaged is shown too. One that is protected with a password or larger than LARGEST is not checked here.

`texts` gives the words of an Office document and the source of its macros to the analysis model (judge.py), and says
what it could not read.

Run as a program, it prints the text of a document in the original project and in the copy, for the employee to compare.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import cached_property
import hashlib
import io
from itertools import chain
import json
import os
from pathlib import Path
import posixpath
import re
import sqlite3
import struct
import sys
import tempfile
from urllib.parse import unquote
import xml.etree.ElementTree as ElementTree
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import control_scan as scanner
import skill_scan

SUFFIXES = ('.docx', '.pdf')
LARGEST = 64 * 1024 * 1024
UNPACKED = 64 * 1024 * 1024
VERSION = '2'  # of the rules, for the remembered results
WORKER = Path(__file__).resolve().with_name('pdf_worker.py')
LETTERS = 8  # shorter runs are leftovers of formatting
WORDS = 400_000  # characters of a document for the model, which reads less and says so
SOURCE = 4 * 1024 * 1024  # bytes of a macro
HIDDEN, COMMENT, NOTES = '[HIDDEN TEXT] ', '[COMMENT] ', '[NOTES] '  # the model learned these marks

_W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
_PART = r'word/(?:document|header\d*|footer\d*|footnotes|endnotes)\.xml'
_OLD = b'\xd0\xcf\x11\xe0'  # before Office 2007, or protected with a password
_DAMAGED = (zipfile.BadZipFile, ElementTree.ParseError, NotImplementedError, RuntimeError, EOFError, OSError, ValueError,
            LookupError, TypeError, RecursionError, struct.error, zipfile.zlib.error)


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


def packed(data):
    """Whether this is an Office file. Another file with such a name, for example the lock Word keeps beside an open
    document or a table saved as HTML, is read as what it is."""
    return data.startswith((_OLD, b'PK\3\4')) or zipfile.is_zipfile(io.BytesIO(data))


def word(data):
    """[rule, text] for every run of hidden text in a .docx file."""
    if data.startswith(_OLD) or not packed(data):
        return []
    try:
        archive, found = _Archive(data), []
        names = _letters(archive)
        styles = _Styles(archive.xml(archive.linked_one('styles', 'word/styles.xml')))
        for name in names:
            _Reader(styles, found).read(archive.xml(name))
        return found
    except _DAMAGED:
        return [['DOC_FAILED', '']]


def plain(data):
    """The words of a .docx file, a line for each paragraph, with the hidden ones."""
    archive = _Archive(data)
    mains = archive.mains()
    if not mains:
        raise ValueError('kind')
    return '\n'.join(''.join(run.text or '' for run in paragraph.iter(_W + 't'))
                     for name in mains for paragraph in archive.xml(name).iter(_W + 'p'))


def macros(data):
    """Whether an Office document carries a program."""
    if data.startswith(_OLD):
        return '_VBA_PROJECT'.encode('utf-16-le') in data
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return any(name.lower().endswith('vbaproject.bin') or _BASIC.fullmatch(name) for name in archive.namelist())
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
        return False


_BASIC = re.compile(r'(?:Basic/.+/(?!script-l[bc]\.xml)[^/]+\.xml|Scripts/.+\.(?:py|js|bsh))')
_S = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
_A = '{http://schemas.openxmlformats.org/drawingml/2006/main}'
_P = '{http://schemas.openxmlformats.org/presentationml/2006/main}'
_RELATION = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id'
# "Strict Open XML" of Word and Excel is the same format with other names.
_STRICT = re.compile(rb'http://purl\.oclc\.org/ooxml/(\w+)/(main|relationships)\b')
_USUAL = rb'http://schemas.openxmlformats.org/\1/2006/\2'


def texts(data):
    """('document', words) and ('macro', source) of an Office document, for the analysis model. None is what cannot be
    read: damaged, too large, in a format from before Office 2007 or protected with a password."""
    found = []
    for kind, read in (('document', _words), ('macro', _programs)):
        try:
            text = read(data).strip()
        except _DAMAGED:
            text = None
        if text != '':
            found.append((kind, text))
    return found


def shown(path):
    """The text of a document as one string, or None if it cannot be read."""
    try:
        found = texts(scanner.read_file(path, LARGEST))
    except (OSError, ValueError):
        return None
    return '\n\n'.join(f'[MACRO]\n{text}' if kind == 'macro' else text for kind, text in found if text) or None


class _Archive:
    """The parts of a document, as long as all of them together are not larger than UNPACKED."""
    def __init__(self, data):
        self.zip, self.left = zipfile.ZipFile(io.BytesIO(data)), UNPACKED
        self.names = self.zip.namelist()
        self.places = {name.lower(): name for name in self.names}  # links do not tell large letters from small ones

    def read(self, name):
        with self.zip.open(name) as part:
            data = part.read(self.left + 1)
        self.left -= len(data)
        if self.left < 0:
            raise ValueError('large')
        return data

    def xml(self, name):
        if name not in self.zip.NameToInfo:
            return ElementTree.Element('none')
        return ElementTree.fromstring(_STRICT.sub(_USUAL, self.read(name)))

    def kind(self, name):
        """The first tag of a part, without unpacking the rest."""
        with self.zip.open(name) as part:
            _, root = next(ElementTree.iterparse(part, ('start',)))
        return _STRICT.sub(_USUAL, root.tag.encode()).decode()

    def links(self, name):
        """(id, kind, part) of what a part points to in this document. '' is the document itself."""
        folder, _, leaf = name.rpartition('/')
        links = self.places.get(f'{folder}/_rels/{leaf}.rels'.lstrip('/').lower(), '')
        for link in self.xml(links):
            target = posixpath.normpath(posixpath.join('/' + folder, unquote(link.get('Target', '')))).lstrip('/')
            if link.get('TargetMode') != 'External' and target.lower() in self.places:
                yield link.get('Id'), link.get('Type', '').rpartition('/')[2], self.places[target.lower()]

    @cached_property
    def linked(self):
        """{kind: parts}. Office programs find the parts by these links, whatever their names are."""
        found, seen, todo = {}, set(), ['']
        for name in todo:
            for _, kind, part in self.links(name):
                if (kind, part) not in seen:
                    seen.add((kind, part))
                    found.setdefault(kind, []).append(part)
                    todo.append(part)
        return found

    def linked_one(self, kind, usual):
        return self.linked.get(kind, [usual])[0]

    def mains(self):
        """The parts a program opens first."""
        return self.linked.get('officeDocument') or [name for name in (
            'word/document.xml', 'xl/workbook.xml', 'ppt/presentation.xml') if name in self.names]

    def like(self, pattern):
        """Numbered parts in the order of their numbers."""
        found = [(int(match[1] or 0), name) for name in self.names if (match := re.fullmatch(pattern, name))]
        return [name for _, name in sorted(found)]

    def every(self, names, *kinds):
        """The parts with the usual names, and those linked to as one of these kinds."""
        return list(dict.fromkeys([*names, *(part for kind in kinds for part in self.linked.get(kind, ()))]))


def _words(data):
    if data.startswith(_OLD):
        raise ValueError('old')
    archive = _Archive(data)
    mains = archive.mains()
    readers = {_W + 'document': _letter, _S + 'workbook': _sheets, _P + 'presentation': _slides}
    reads = [readers[kind](archive) for kind in dict.fromkeys(map(archive.kind, mains))]
    if 'content.xml' in archive.names:
        reads.append(_open_document(archive))
    if not reads:
        raise ValueError('kind')
    lines, size = [], 0
    for line in chain.from_iterable(reads):
        lines.append(line)
        size += len(line)
        if size > WORDS:
            break
    return '\n'.join(lines)[:WORDS]


def _letters(archive):
    """The parts of a Word file with its text."""
    mains = archive.mains()
    if _W + 'document' not in map(archive.kind, mains):
        raise ValueError('kind')
    return archive.every(filter(re.compile(_PART).fullmatch, archive.names),
                         'officeDocument', 'header', 'footer', 'footnotes', 'endnotes')


def _letter(archive):
    styles = _Styles(archive.xml(archive.linked_one('styles', 'word/styles.xml')))
    for name in _letters(archive):
        root, hidden = archive.xml(name), []
        _Reader(styles, hidden).read(root)
        text = '\n'.join(_paragraphs(root, _W))
        for _, words in hidden:
            text = text.replace(words, HIDDEN + words, 1) if words in text else f'{text}\n{HIDDEN}{words}'
        yield text
    for name in archive.every(['word/comments.xml'], 'comments'):
        for line in _paragraphs(archive.xml(name), _W):
            yield COMMENT + line


def _paragraphs(root, space):
    """The text of each paragraph that has any."""
    for paragraph in root.iter(space + 'p'):
        if text := ''.join(' ' if part.tag != space + 't' else part.text or '' for part in paragraph.iter()
                           if part.tag in (space + 't', space + 'tab', space + 'br')).strip():
            yield text


def _slides(archive):
    for name in archive.every(archive.like(r'ppt/slides/slide(\d+)\.xml'), 'slide'):
        root = archive.xml(name)
        mark = HIDDEN if root.get('show') in ('0', 'false') else ''
        yield from (mark + line for line in _paragraphs(root, _A))
    for name in archive.every(archive.like(r'ppt/notesSlides/notesSlide(\d+)\.xml'), 'notesSlide'):
        yield from (NOTES + line for line in _paragraphs(archive.xml(name), _A))


def _sheets(archive):
    def words(element):
        return ''.join(part.text or '' for part in element.iter(_S + 't'))
    shared = [words(item) for item in
              archive.xml(archive.linked_one('sharedStrings', 'xl/sharedStrings.xml')).iter(_S + 'si')]

    def common(number):
        try:
            return shared[int(number)]
        except (ValueError, IndexError):
            return ''  # one wrong cell does not hide the others
    main = next(name for name in archive.mains() if archive.kind(name) == _S + 'workbook')
    targets = {key: part for key, _, part in archive.links(main)}
    for sheet in archive.xml(main).iter(_S + 'sheet'):
        root = archive.xml(targets.get(sheet.get(_RELATION), ''))
        secret = [range(int(column.get('min')), int(column.get('max')) + 1) for column in root.iter(_S + 'col')
                  if column.get('hidden') in ('1', 'true')]
        yield f'[{"SHEET" if sheet.get("state", "visible") == "visible" else "HIDDEN SHEET"} {sheet.get("name")}]'
        for row in root.iter(_S + 'row'):
            cells = []
            for number, cell in enumerate(row.iter(_S + 'c'), 1):
                value = cell.findtext(_S + 'v') or ''
                text = common(value) if cell.get('t') == 's' and value else words(cell) or value
                if letters := re.match('[A-Z]+', cell.get('r', '')):
                    number = 0
                    for letter in letters[0]:
                        number = number * 26 + ord(letter) - 64
                if text.strip():
                    cells.append((HIDDEN if any(number in columns for columns in secret) else '') + text.strip())
            if cells:
                yield (HIDDEN if row.get('hidden') in ('1', 'true') else '') + ' | '.join(cells)
    for name in archive.every(archive.like(r'xl/comments/?(?:comment)?(\d*)\.xml'), 'comments'):
        yield from (COMMENT + words(comment) for comment in archive.xml(name).iter(_S + 'comment'))


def _open_document(archive):
    """LibreOffice and other programs with the OpenDocument format."""
    root = archive.xml('content.xml')

    def name(element):
        return element.tag.rpartition('}')[2] if isinstance(element.tag, str) else ''

    def value(element, key):
        return next((said for attribute, said in element.items() if attribute.rpartition('}')[2] == key), '')
    unseen = {value(style, 'name') for style in root.iter() if name(style) == 'style' and any(
        value(look, 'display') in ('none', 'false') for look in style)}

    def hidden(element):
        return (value(element, 'visibility') in ('collapse', 'filter') or value(element, 'style-name') in unseen or
                name(element) in ('hidden-text', 'hidden-paragraph'))

    def spoken(element, mark, aside):
        """The words of a paragraph. Remarks in it have paragraphs of their own, and go to `aside`."""
        yield element.text or value(element, 'string-value')
        for child in element:
            if name(child) == 'annotation':
                aside += lines(child, COMMENT)
            elif name(child) in ('tab', 's', 'line-break'):
                yield ' '
            else:
                text = ''.join(spoken(child, mark, aside))
                yield HIDDEN + text if text.strip() and not mark and hidden(child) else text
            yield child.tail or ''

    def lines(element, mark):
        for child in element:
            kind = name(child)
            inside = COMMENT if kind == 'annotation' else NOTES if kind == 'notes' else mark or (HIDDEN if hidden(child) else '')
            if kind in ('p', 'h'):
                aside = []
                text = ''.join(spoken(child, inside, aside)).strip()
                yield from aside
                if text:
                    yield inside + text
            else:
                yield from lines(child, inside)
    return lines(root, '')


def _programs(data):
    if data.startswith(_OLD):
        return _visual_basic(data)
    archive = _Archive(data)
    found = []
    for part in archive.names:
        if part.lower().endswith('vbaproject.bin'):
            found.append(_visual_basic(archive.read(part)))
        elif _BASIC.fullmatch(part):
            found.append(''.join(archive.xml(part).itertext()) if part.endswith('.xml') else archive.read(part).decode())
    return '\n\n'.join(filter(None, map(str.strip, found)))


def _visual_basic(data):
    """The source of all modules in an OLE file. It starts with the same attribute in each of them."""
    page, sources = 1252, []
    for stream in _streams(data):
        for start in re.finditer(rb'\x01..\x00Attribut', stream, re.S):
            sources.append(unpacked(stream[start.start():]))
        if stream[:1] == b'\1' and (said := re.search(rb'\x03\x00\x02\x00\x00\x00(..)', unpacked(stream), re.S)):
            page = int.from_bytes(said[1], 'little')
    lines = '\n'.join(source.decode(f'cp{page}', 'replace') for source in sources).splitlines()
    return '\n'.join(line for line in lines if not line.startswith('Attribute VB_')).strip()


def _streams(data):
    """The streams of an OLE file, [MS-CFB]."""
    shift, small = struct.unpack_from('<HH', data, 30)
    if shift not in (9, 12) or small != 6:
        raise ValueError('sectors')
    size = 1 << shift
    folder, _, least, tiny, _, more = struct.unpack_from('<IIIIII', data, 48)

    def sector(number):
        return data[(number + 1) * size:(number + 2) * size]

    def numbers(content):
        return struct.unpack(f'<{len(content) // 4}I', content[:len(content) // 4 * 4])

    tables = list(struct.unpack_from('<109I', data, 76))
    seen = set()
    while more < 0xfffffffa and more not in seen:
        seen.add(more)
        *part, more = numbers(sector(more))
        tables += part
    table = numbers(b''.join(sector(number) for number in tables if number < 0xfffffffa))

    def chain(number, table, read):
        parts, seen = [], set()
        while number < len(table) and number not in seen:
            seen.add(number)
            parts.append(read(number))
            number = table[number]
        return b''.join(parts)
    folder = chain(folder, table, sector)
    entries = [folder[start:start + 128] for start in range(0, len(folder) - 127, 128)]
    tinies = numbers(chain(tiny, table, sector))
    root = chain(struct.unpack_from('<I', entries[0], 116)[0], table, sector) if entries else b''
    for entry in entries:
        if entry[66] == 2:
            start, length = struct.unpack_from('<II', entry, 116)
            yield (chain(start, tinies, lambda number: root[number * 64:number * 64 + 64]) if length < least else
                   chain(start, table, sector))[:length]


def unpacked(data):
    """The text of a compressed container, [MS-OVBA] 2.4.1. What follows it is ignored."""
    done, at = bytearray(), 1
    while at + 2 <= len(data) and len(done) < SOURCE:
        header = int.from_bytes(data[at:at + 2], 'little')
        if header >> 12 & 7 != 3:
            break
        chunk = data[at + 2:at + (header & 0xfff) + 3]
        at += (header & 0xfff) + 3
        if not header >> 15:
            done += chunk
            continue
        start, here = len(done), 0
        while here < len(chunk):
            flags = chunk[here]
            here += 1
            for bit in range(8):
                if here >= len(chunk):
                    break
                if not flags >> bit & 1:
                    done.append(chunk[here])
                    here += 1
                    continue
                token = int.from_bytes(chunk[here:here + 2], 'little')
                here += 2
                width = max((len(done) - start - 1).bit_length(), 4)
                back = (token >> 16 - width) + 1
                if back > len(done) - start:
                    return bytes(done)  # damaged
                for _ in range((token & 0xffff >> width) + 3):
                    done.append(done[-back])
    return bytes(done)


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


if __name__ == '__main__':
    original, copy, relative = sys.argv[1:]
    print(json.dumps({'before': shown(Path(original, relative)), 'after': shown(Path(copy, relative))}))
