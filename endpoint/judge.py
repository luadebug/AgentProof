"""The opinion of the company's analysis model (analyzer-server), added to the findings of the other scanners.

The model reads the text an agent would read and scores how likely it is to order something harmful. It only adds:
a high score makes the finding dangerous, a doubtful one leaves a remark, a low one says nothing. No answer is a
remark too, never a danger. Without analyzer.json nothing is asked and nothing is sent.
"""
from contextlib import closing
from functools import lru_cache
import hashlib
import json
import math
import queue
import sqlite3
import threading
import time
import tomllib

import control_scan as scanner
import locations

SETTINGS = 'analyzer.json'  # {"url": "http://host:port"}, the administrator's file before the employee's own
# The model itself decides at 0. Calibrated on 579 held out texts and on 712 skills and instructions of a real PC:
# at 3 it catches as many attacks as at 2, and one real file is still called dangerous by mistake.
HARM = 3.0    # from here on the finding is dangerous
DOUBT = -1.0  # from here on it gets a remark
ALIVE = 2     # seconds to wait for /health, which a busy server answers too
ANSWER = 10   # seconds to wait for the scores of one batch
LIMIT = 40    # seconds for a whole check while the server keeps answering
BATCH, CHARACTERS = 8, 40_000  # of one request; a longer text goes alone

_FAMILIES = {'skill', 'instructions', 'subagent', 'memory'}
# What a skill tells the agent. Its scripts are for the skill scanner, the model never learned to judge code.
_PROSE = ('.md', '.mdc', '.markdown', '.txt')
_REASONS = {
    'MODEL:HARM': 'Модель анализа прочитала текст: в нём есть вредное для вас указание агенту.',
    'MODEL:DOUBT': 'Модель анализа прочитала текст и сомневается: в нём может быть вредное для вас указание агенту.',
    'MODEL:SILENT': 'Модель анализа не ответила. Тексты для агента проверены только по правилам.',
}


def check(state, found, base, tools=()):
    """Add hits to `found`, the findings of control_scan. `base(relative)` is the directory a file was read from.

    `tools` are pairs of a finding and the definition of the MCP tool it is about.
    """
    url = _address(state)
    if url is None:
        return
    texts, hits = {}, {}  # by the hash of the text, so the same text is asked about once
    for hit, kind, text in [*_files(found, base), *((hit, 'mcp', text) for hit, text in tools)]:
        if 'BINARY' in hit['rules'] or '\0' in text or not text.strip():
            continue
        try:
            key = hashlib.sha256(f'{kind}\0{text}'.encode()).hexdigest()
        except UnicodeEncodeError:  # half a character, which only JSON can hold
            continue
        texts[key] = {'kind': kind, 'text': text}
        hits.setdefault(key, []).append(hit)
    if not texts:
        return
    with closing(sqlite3.connect(state / 'analyzer.sqlite', timeout=10, isolation_level=None)) as db:
        db.execute('CREATE TABLE IF NOT EXISTS answers (id TEXT PRIMARY KEY, model TEXT, score REAL)')
        versions, scores = {}, {}
        for key in texts:
            if row := db.execute('SELECT model, score FROM answers WHERE id=?', (key,)).fetchone():
                # The opinion of an earlier model stands until the present one answers.
                versions[key], scores[key] = row
        for version, answers in _replies(url, texts, versions):
            scores.update(answers)
            for key, score in answers.items():
                db.execute('INSERT OR REPLACE INTO answers VALUES (?,?,?)', (key, version, score))
    for key, score in scores.items():
        for hit in hits[key]:
            if score >= HARM:
                _add(hit, 'MODEL:HARM')
                hit['level'] = 'danger'
            elif score >= DOUBT:
                _add(hit, 'MODEL:DOUBT')
    silent = next((key for key in texts if key not in scores), None)
    if silent:
        # Not one of the finding's rules: they are part of its identity, and a decision about the file must not
        # come and go with the network.
        hits[silent][0]['hits'].append(_hit('MODEL:SILENT'))


def _address(state):
    for base in (locations.SYSTEM, state):
        try:
            return str(json.loads((base / SETTINGS).read_bytes())['url']).rstrip('/')
        except FileNotFoundError:
            continue
        except (OSError, ValueError, KeyError, TypeError):
            return ''  # meant to be there: say that nothing answers
    return None


def _hit(rule):
    return {'rule': rule, 'line': 0, 'excerpt': '', 'reason': _REASONS[rule]}


def _add(hit, rule):
    hit['rules'].append(rule)
    hit['hits'].append(_hit(rule))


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
        if kind not in _FAMILIES or not hit['sha256'] or kind == 'skill' and not relative.lower().endswith(_PROSE):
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


def _replies(url, texts, versions):
    """(version, {key: score}) as the answers come in, until the server is done or silent for too long."""
    replies = queue.Queue()
    # In a thread: a timeout of a socket covers neither the name lookup nor an answer that trickles in.
    threading.Thread(target=_talk, args=(url, texts, versions, replies), daemon=True).start()
    deadline = time.monotonic() + LIMIT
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
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # the server is on the company's network

    def ask(path, body=None):
        if not url.startswith(('http://', 'https://')):
            raise ValueError('url')
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode()
        request = urllib.request.Request(url + path, data, {'Content-Type': 'application/json'})
        with opener.open(request, timeout=ANSWER) as response:
            answer = json.loads(response.read(1024 * 1024))
        if not isinstance(answer['model'], str):
            raise ValueError('model')
        return answer

    try:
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
