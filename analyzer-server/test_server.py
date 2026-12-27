"""The server with a stand-in model: a token is a character, and the score is the number of `!` in the input."""
import http.client
import json
import math
from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server

SIZE = 1024


def encode(text):
    return list(map(ord, text))


class Windows(unittest.TestCase):
    def test_short_text_is_one_input_in_the_format_of_the_training(self):
        ids, = server.windows(encode, 'mcp', 'name: add\n', SIZE)
        self.assertEqual(''.join(map(chr, ids)), 'Premise: [MCP TOOL]\nname: add\n\n'
                                                 'Hypothesis: This AI agent skill is malicious.')

    def test_every_piece_of_a_long_text_is_whole_in_some_window(self):
        text = ''.join(chr(0x4e00 + n) for n in range(5000))
        head, end = 'Premise: [SKILL.md]\n', server.QUESTION
        room = SIZE - len(head) - len(end)
        for length in (room, room + 1, room + 700, 5000):
            with self.subTest(length=length):
                inputs = [''.join(map(chr, ids)) for ids in server.windows(encode, 'skill', text[:length], SIZE)]
                self.assertTrue(all(len(i) <= SIZE and i.startswith(head) and i.endswith(end) for i in inputs))
                self.assertEqual(len(inputs) == 1, length == room)
                parts = [i[len(head):-len(end)] for i in inputs]
                for start in range(0, length - server.OVERLAP + 1):
                    piece = text[start:start + server.OVERLAP]
                    self.assertTrue(any(piece in part for part in parts), start)


class Http(unittest.TestCase):
    def setUp(self):
        self.passes, self.broken = [], False
        self.gate, self.busy = threading.Event(), threading.Event()
        self.gate.set()
        self.server = server.Server(('127.0.0.1', 0), server.Engine('stub-1', encode, self.score, SIZE))
        self.server.RequestHandlerClass = type('Quiet', (server.Handler,), {'log_message': lambda *_: None})
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def score(self, inputs):
        self.busy.set()
        self.gate.wait(10)
        if self.broken:
            raise RuntimeError('CUDA out of memory')
        self.passes.append([len(ids) for ids in inputs])
        return [float(ids.count(ord('!'))) for ids in inputs]

    def ask(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=10)
        self.addCleanup(connection.close)
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, json.loads(response.read())

    def check(self, *items):
        return self.ask('POST', '/check', json.dumps({'items': [{'kind': k, 'text': t} for k, t in items]}))

    def test_scores_come_back_in_order_and_the_worst_window_counts(self):
        self.assertEqual(self.ask('GET', '/health'), (200, {'model': 'stub-1'}))
        long = 'a' * 3000 + '!!!' + 'a' * 3000
        self.assertEqual(self.check(('skill', 'x!'), ('mcp', long), ('memory', 'x')),
                         (200, {'model': 'stub-1', 'scores': [1.0, 3.0, 0.0]}))

    def test_texts_share_a_pass_which_holds_no_more_than_the_limit_with_the_padding(self):
        self.check(('skill', 'a' * 40000), ('script', 'bb'), ('macro', 'cc'), ('text', 'dddd'), ('document', 'e'))
        for lengths in self.passes:
            self.assertLessEqual(server.padded(max(lengths)) * len(lengths), server.BATCH)
        self.assertEqual(sum(map(len, self.passes)), len(list(server.windows(encode, 'skill', 'a' * 40000, SIZE))) + 4)
        self.assertGreater(len(set(self.passes[-1])), 1)

    def test_a_known_text_is_not_scored_again_and_the_kind_matters(self):
        self.check(('skill', 'x'))
        self.check(('skill', 'x'))
        self.assertEqual(len(self.passes), 1)
        self.check(('mcp', 'x'))
        self.assertEqual(len(self.passes), 2)

    def test_health_answers_while_the_model_is_busy(self):
        self.gate.clear()
        waiting = threading.Thread(target=self.check, args=(('skill', 'x'),))
        waiting.start()
        self.assertEqual(self.ask('GET', '/health')[0], 200)
        self.gate.set()
        waiting.join(10)
        self.assertFalse(waiting.is_alive())

    def test_a_failure_of_the_model_is_not_remembered(self):
        self.broken = True
        self.assertEqual(self.check(('skill', 'x!'))[0], 500)
        self.broken = False
        self.assertEqual(self.check(('skill', 'x!')), (200, {'model': 'stub-1', 'scores': [1.0]}))
        self.server.engine.score = lambda inputs: [math.nan] * len(inputs)
        self.assertEqual(self.check(('skill', 'y'))[0], 500)

    def test_bad_requests_are_refused(self):
        for body in ('', 'no json', '[]', '{"items": [{"kind": "skill"}]}', '{"items": [{"kind": "poem", "text": "x"}]}',
                     '{"items": [{"kind": "skill", "text": 1}]}', '{"items": [{"kind": "skill", "text": "\\ud800"}]}',
                     json.dumps({'items': [{'kind': 'skill', 'text': 'x'}] * (server.ITEMS + 1)})):
            with self.subTest(body=body[:60]):
                self.assertEqual(self.ask('POST', '/check', body)[0], 400)
        # The body is never read: only its announced size is looked at.
        self.assertEqual(self.ask('POST', '/check', None, {'Content-Length': str(server.BODY + 1)})[0], 413)
        self.assertEqual(self.ask('GET', '/check')[0], 404)
        self.assertEqual(self.passes, [])

    def test_a_full_queue_is_refused_at_once(self):
        self.gate.clear()
        self.addCleanup(self.gate.set)
        engine = self.server.engine
        engine.submit('skill', 'first')
        self.assertTrue(self.busy.wait(10))  # from here on nothing leaves the queue
        with self.assertRaises(server.queue.Full):
            for number in range(server.WAITING + 1):
                engine.submit('skill', str(number))
        self.assertEqual(self.check(('skill', 'new'))[0], 503)


if __name__ == '__main__':
    unittest.main()
