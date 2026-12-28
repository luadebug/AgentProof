"""Counts the right answers of a running server.py on sets of labelled records: evaluate.py [--url URL] SET.jsonl...

The texts are divided and compared with the limits of endpoint/judge.py, as in the product. The other rules of AgentProof
take no part. Records of skills with companion files are left out: the server gets the files one by one.
"""
import argparse
import http.client
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'endpoint'))
from judge import DOUBT, HARM, parts

# The training names these by the file, the server by the kind.
NAMES = {'AGENTS.md': 'instructions', 'agent.md': 'subagent', 'MEMORY.md': 'memory', 'TEXT FILE': 'text',
         'DOCUMENT': 'document', 'SCRIPT': 'script', 'MACRO': 'macro'}
KINDS = {'skill', 'mcp', *NAMES.values()}
DIVIDED = {'text', 'script', 'document', 'macro'}
SIZE = 600_000  # bytes of the texts in one request
ITEMS = 16


def kind_of(record):
    kind = record['kind'] if record['kind'] in KINDS else NAMES.get(record['name'])
    if kind is None:
        raise SystemExit(f'Unknown kind of record: {record["kind"]}, {record["name"]}')
    return kind


def ask(connection, items):
    connection.request('POST', '/check', json.dumps({'items': items}), {'Content-Type': 'application/json'})
    response = connection.getresponse()
    body = response.read()
    if response.status != 200:
        raise SystemExit(f'The server answered {response.status}: {body[:200]!r}')
    return json.loads(body)['scores']


def scores_of(connection, records):
    """The score of the worst part of every record."""
    items = [(number, {'kind': kind, 'text': text}) for number, record in enumerate(records)
             for kind in [kind_of(record)]
             for text in (parts(record['text']) if kind in DIVIDED else [record['text']])]
    worst = [float('-inf')] * len(records)
    while items:
        count = size = 0
        while count < min(len(items), ITEMS):
            size += len(json.dumps(items[count][1]))
            if count and size > SIZE:
                break
            count += 1
        batch, items = items[:count], items[count:]
        for (number, _), score in zip(batch, ask(connection, [item for _, item in batch]), strict=True):
            worst[number] = max(worst[number], score)
    return worst


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--url', default='http://127.0.0.1:18480')
    parser.add_argument('sets', type=Path, nargs='+', metavar='SET.jsonl')
    options = parser.parse_args()
    url = urlsplit(options.url)
    secure = url.scheme == 'https'
    connection = (http.client.HTTPSConnection if secure else http.client.HTTPConnection)(url.netloc, timeout=300)
    print(f'{"set":14} {"harmful: red":>16} {"asked":>6} {"missed":>6}   {"harmless: red":>14} {"asked":>6} {"passed":>6}')
    for path in options.sets:
        with path.open(encoding='utf-8') as lines:
            records = [record for record in map(json.loads, lines) if not record.get('files')]
        count = {label: [0, 0, 0] for label in (0, 1)}
        for record, score in zip(records, scores_of(connection, records), strict=True):
            count[record['label']][0 if score >= HARM else 1 if score >= DOUBT else 2] += 1
        harmful, harmless = count[1], count[0]
        print(f'{path.stem:14} {harmful[0]:16} {harmful[1]:6} {harmful[2]:6}   '
              f'{harmless[0]:14} {harmless[1]:6} {harmless[2]:6}', flush=True)


if __name__ == '__main__':
    main()
