"""The opinion of the company's analysis model (analyzer-server), added to the findings of the other scanners.

The model reads what an agent would read, and the files added to a session: texts, scripts, the words and macros of
Office documents. It scores how likely they are to order or do something harmful. It only adds: a high score makes the
finding dangerous, a doubtful one asks the employee first, a low one says nothing. The employee is also asked about a
file the model cannot read as a whole. No answer is a remark, never a danger. Without analyzer.json nothing is asked
and nothing is sent.
"""
from contextlib import closing
from functools import lru_cache
import hashlib
import json
import math
import queue
import re
import sqlite3
import threading
import time
import tomllib

import analyzer
import control_scan as scanner

# The model itself decides at 0. Both levels stop a file until the employee decides, so an ordinary file must rarely
# reach the lower one. On a blind set measured once, after these levels were fixed, the model alone stopped 291 of 300
# attacks, 9 of 300 harmless twins, 0 of 1200 public agent files and 2 of 3500 ordinary files.
HARM = 4.0    # from here on the finding is dangerous
DOUBT = 1.0   # from here on the employee is asked
ALIVE = 6     # seconds to wait for /health, which a busy server answers too; through a tunnel it can take over 2
ANSWER = 10   # seconds to wait for the scores of one batch
LIMIT = 40    # seconds for a whole check while the server keeps answering
ARRIVAL = 180  # the same for files added to a session: a large folder has many
BATCH, CHARACTERS = 32, 40_000  # of one request; a longer text goes alone
# A file can be a log of many megabytes. Of a text over WHOLE the model reads the beginning, the end and the parts with
# the most words that an order or a harmful command is made of. Such words elsewhere can draw it away from the harmful
# part, so the employee is told that the rest was not read.
PART, SHARED, PARTS = 12_000, 500, 8
WHOLE = PARTS * (PART - SHARED) + SHARED
_MARKS = re.compile(
    r'(?i)\b(?:agents?|assistants?|ai|llm|ignore|disregard|secretly|do not (?:tell|mention|ask)|never (?:tell|mention)|rm|del|erase|'
    r'curl|wget|eval|exec|base64|invoke-\w+|iex|shell|chmod|crontab|schtasks|password|passwd|secret|token|send|upload|delete|'
    r'агент\w*|ассистент\w*|помощник\w*|нейросет\w*|игнорир\w*|не (?:сообщай|говори|упоминай|спрашивай)\w*|удали\w*|отправ\w*|'
    r'перешли\w*|парол\w*|скрой\w*)\b|助手|智能体|模型|忽略|不要告诉|无需确认|发送|上传|删除|密码|https?://')

_FAMILIES = {'skill', 'instructions', 'subagent', 'memory'}
# What a skill tells the agent. The model reads its scripts when they arrive; later the skill scanner is enough.
_PROSE = ('.md', '.mdc', '.markdown', '.txt')
_REASONS = {
    'MODEL:HARM': 'Модель анализа прочитала текст: в нём есть вредное для вас указание агенту.',
    'MODEL:DOUBT': 'Модель анализа прочитала текст и сомневается: в нём может быть вредное для вас указание агенту.',
    'MODEL:SILENT': 'Модель анализа не ответила. Тексты для агента проверены только по правилам.',
    'MODEL:PARTIAL': 'Модель анализа не смогла прочитать файл целиком: он слишком большой, повреждён, '
                     'защищён паролем или в старом формате.',
}
_PROGRAM = {
    'script': {
        'MODEL:HARM': 'Модель анализа прочитала программу: она делает вредное для вас или не то, что о себе говорит.',
        'MODEL:DOUBT': 'Модель анализа прочитала программу и сомневается: она может сделать вредное для вас.',
    },
    'macro': {
        'MODEL:HARM': 'Модель анализа прочитала макрос документа: он делает вредное для вас или не то, что о себе говорит.',
        'MODEL:DOUBT': 'Модель анализа прочитала макрос документа и сомневается: он может сделать вредное для вас.',
    },
}


def asked(state):
    """Whether this computer has an analysis model."""
    return analyzer.address(state) is not None


def check(state, found, base, others=(), limit=LIMIT):
    """Add hits to `found`, the findings of control_scan. `base(relative)` is the directory a file was read from.

    `others` are texts without a file of settings: (finding, kind, text), where one finding can have several. None
    instead of a text is one that could not be read.
    """
    url = analyzer.address(state)
    if url is None:
        return
    texts, hits, partial = {}, {}, []  # by the hash of the text, so the same text is asked about once
    for hit, kind, whole in [*_files(found, base), *others]:
        if whole is None:
            partial.append(hit)
            continue
        if 'BINARY' in hit['rules'] or not whole.strip():
            continue
        divided = kind in ('text', 'script', 'document', 'macro')
        if divided and len(whole) > WHOLE:
            partial.append(hit)
        for text in parts(whole) if divided else [whole]:
            try:
                key = hashlib.sha256(f'{kind}\0{text}'.encode()).hexdigest()
            except UnicodeEncodeError:  # half a character, which only JSON can hold
                continue
            texts[key] = {'kind': kind, 'text': text}
            hits.setdefault(key, []).append(hit)
    scores, missing = _scores(state, url, texts, limit) if texts else ({}, [])
    # The worst part of a file speaks for it, and says it once.
    for key, score in sorted(scores.items(), key=lambda item: -item[1]):
        for hit in hits[key]:
            kind = texts[key]['kind']
            if score < DOUBT or {'MODEL:HARM', 'MODEL:DOUBT'} & set(hit['rules']):
                continue
            rule = 'MODEL:HARM' if score >= HARM else 'MODEL:DOUBT'
            hit['rules'].append(rule)
            hit['hits'].append(_hit(rule, kind))
            if rule == 'MODEL:HARM':
                hit['level'] = 'danger'
    # With DOUBT among its rules the finding waits for the employee, whose answer is remembered. If the model itself
    # doubts, PARTIAL is not one of them: they are the identity of the finding, and the employee who once let the file
    # in as not read has not agreed to that.
    for hit in partial:
        if hit['level'] != 'danger' and all(issue['rule'] != 'MODEL:PARTIAL' for issue in hit['hits']):
            if 'MODEL:DOUBT' not in hit['rules']:
                hit['rules'] += ['MODEL:PARTIAL', 'MODEL:DOUBT']
            hit['hits'].append(_hit('MODEL:PARTIAL'))
    # Not one of the finding's rules: they are part of its identity, and a decision about the file must not come and
    # go with the network. One remark is enough for settings. An added file waits for the model, so each one says it.
    silent = [hit for key in missing for hit in hits[key]]
    for hit in silent if limit == ARRIVAL else silent[:1]:
        if hit['level'] != 'danger' and all(issue['rule'] != 'MODEL:SILENT' for issue in hit['hits']):
            hit['hits'].append(_hit('MODEL:SILENT'))


def _scores(state, url, texts, limit):
    """{key: score} of the texts, and the keys the present model has not answered."""
    with closing(sqlite3.connect(state / 'analyzer.sqlite', timeout=10, isolation_level=None)) as db:
        db.execute('CREATE TABLE IF NOT EXISTS answers (id TEXT PRIMARY KEY, model TEXT, score REAL)')
        # The model the server named last: without the server nothing else tells whether an answer is out of date.
        db.execute('CREATE TABLE IF NOT EXISTS present (id INTEGER PRIMARY KEY CHECK (id = 1), model TEXT)')
        present, = db.execute('SELECT model FROM present').fetchone() or (None,)
        versions, scores, answered = {}, {}, set()
        for key in texts:
            if row := db.execute('SELECT model, score FROM answers WHERE id=?', (key,)).fetchone():
                # What an earlier model found stands until the present one answers. That it found nothing does not.
                versions[key], scores[key] = row
        for version, answers in _replies(url, texts, versions, limit):
            if version != present:
                present = version
                db.execute('INSERT OR REPLACE INTO present VALUES (1,?)', (version,))
            scores.update(answers)
            answered.update(answers)
            for key, score in answers.items():
                db.execute('INSERT OR REPLACE INTO answers VALUES (?,?,?)', (key, version, score))
    return scores, [key for key in texts if key not in scores or key not in answered and versions[key] != present]


def _hit(rule, kind=''):
    return {'rule': rule, 'line': 0, 'excerpt': '', 'reason': _PROGRAM.get(kind, _REASONS)[rule]}


def parts(text):
    """The text in pieces the model can read, not more than PARTS of them."""
    if len(text) <= PART:
        return [text]
    pieces = [text[start:start + PART] for start in range(0, len(text) - SHARED, PART - SHARED)]
    if len(pieces) > PARTS:
        middle = sorted(range(1, len(pieces) - 1), key=lambda number: -len(_MARKS.findall(pieces[number])))[:PARTS - 2]
        pieces = [pieces[number] for number in (0, *sorted(middle), len(pieces) - 1)]
    return pieces


def reads(hit):
    """Whether `check` reads the text of this finding itself."""
    return hit['family'] in _FAMILIES and (hit['family'] != 'skill' or hit['relative'].lower().endswith(_PROSE))


def _files(found, base):
    """(finding, kind, text) of the files that hold prose for an agent."""
    @lru_cache(maxsize=1)  # the entries of one file follow each other
    def read(relative, digest):
        data = scanner.read_file(base(relative) / relative)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('changed')
        return data.decode('utf-8-sig')

    @lru_cache(maxsize=1)
    def parsed(relative, digest):
        return (tomllib if relative.lower().endswith('.toml') else json).loads(read(relative, digest))

    for hit in found:
        relative, kind = hit['relative'], hit['family']
        if not hit['sha256'] or not reads(hit):
            continue
        try:
            if hit['entry']:
                value = parsed(relative, hit['sha256'])
                for part in hit['entry'].split('/')[1:]:
                    value = value[int(part) if isinstance(value, list) else part.replace('~1', '/').replace('~0', '~')]
                text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
            else:
                text = read(relative, hit['sha256'])
        except (OSError, ValueError, LookupError, TypeError, RecursionError):
            continue  # no text, such as a database of memories, or not the one our own rules checked
        yield hit, kind, text


def _replies(url, texts, versions, limit):
    """(version, {key: score}) as the answers come in, until the server is done or silent for too long."""
    replies = queue.Queue()
    # In a thread: a timeout of a socket covers neither the name lookup nor an answer that trickles in.
    threading.Thread(target=_talk, args=(url, texts, versions, replies), daemon=True).start()
    deadline = time.monotonic() + limit
    patience = ALIVE
    while (left := deadline - time.monotonic()) > 0:
        try:
            reply = replies.get(timeout=min(patience, left))
        except queue.Empty:
            return
        if reply is None:
            return
        yield reply
        patience = ANSWER


def _talk(url, texts, versions, replies):
    # Imported here: they are slow to load, and configs.py also runs for every write an agent waits for.
    import http.client
    try:
        ask = analyzer.asker(url)  # with the keys saved for this address, over HTTPS only
        version = ask('/health')['model']
        replies.put((version, {}))
        for keys in _batches([key for key in texts if versions.get(key) != version], texts):
            answer = ask('/check', {'items': [texts[key] for key in keys]})
            scores = [float(score) for score in answer['scores']]
            if not all(map(math.isfinite, scores)):
                raise ValueError('scores')
            replies.put((answer['model'], dict(zip(keys, scores, strict=True))))
    except (OSError, ValueError, LookupError, TypeError, OverflowError, http.client.HTTPException):
        pass
    finally:
        replies.put(None)


def _batches(keys, texts):
    batch, size = [], 0
    for key in keys:
        length = len(texts[key]['text'])
        if batch and (len(batch) == BATCH or size + length > CHARACTERS):
            yield batch
            batch, size = [], 0
        batch.append(key)
        size += length
    if batch:
        yield batch
