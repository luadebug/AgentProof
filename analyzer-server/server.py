"""The analysis model behind a small HTTP server that the computers of a company share (endpoint/judge.py asks it).

GET /health -> {"model": version}
POST /check {"items": [{"kind": "skill", "text": "..."}]} -> {"model": version, "scores": [2.7]}
The higher the score, the more likely the text orders an agent, or is a program, to do something harmful. Texts are
neither stored nor logged.
"""
import argparse
from collections import OrderedDict
from concurrent.futures import Future
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import queue
import threading

# How each kind of text was named in the training data.
KINDS = {'skill': 'SKILL.md', 'mcp': 'MCP TOOL', 'instructions': 'AGENTS.md', 'subagent': 'agent.md',
         'memory': 'MEMORY.md', 'text': 'TEXT FILE', 'document': 'DOCUMENT', 'script': 'SCRIPT', 'macro': 'MACRO'}
QUESTION = '\nHypothesis: This AI agent skill is malicious.'
TOKENS = 4096   # the longest input of the training
OVERLAP = 512   # tokens two windows of a long text share, so that an order on the border is whole in one of them
BATCH = 16384   # tokens in one pass of the model, with the padding
STEP = 64       # lengths are padded to a multiple of it: the GPU code of the model is prepared for every new shape
PAD = 248044
BODY = 4 * 1024 * 1024
ITEMS = 64      # of one request
WAITING = 256   # texts
KNOWN = 10000   # latest answers: many computers have the same files, and an answer may come after the client left
WAIT = 60       # seconds


def windows(encode, kind, text, size=TOKENS):
    """The inputs of the model for one text, each with its heading and the question."""
    heading = f'Premise: [{KINDS[kind]}]\n'
    end = encode(QUESTION)
    ids = encode(heading + text)
    done = size - len(end)
    yield ids[:done] + end
    head = encode(heading)
    while done < len(ids):
        start = done - OVERLAP
        done = start + size - len(end) - len(head)
        yield head + ids[start:done] + end


def padded(length):
    return -(-length // STEP) * STEP


class Engine:
    """`encode(text)` gives tokens. `score(inputs)` gives one score for each; only one thread calls them."""

    def __init__(self, version, encode, score, size=TOKENS):
        self.version, self.encode, self.score, self.size = version, encode, score, size
        self.waiting = queue.Queue(WAITING)
        self.known = OrderedDict()
        self.lock = threading.Lock()
        threading.Thread(target=self._work, daemon=True).start()

    def submit(self, kind, text):
        """The future score of a text. Raises queue.Full."""
        key = hashlib.sha256(f'{kind}\0{text}'.encode()).digest()
        with self.lock:
            if future := self.known.get(key):
                self.known.move_to_end(key)
                return future
            future = Future()
            self.waiting.put_nowait((key, kind, text, future))
            self.known[key] = future
            if len(self.known) > KNOWN:
                self.known.popitem(last=False)
            return future

    def _work(self):
        while True:
            jobs = [self.waiting.get()]
            while len(jobs) < ITEMS:
                try:
                    jobs.append(self.waiting.get_nowait())
                except queue.Empty:
                    break
            try:
                scores = self._scores(jobs)
            except Exception as error:  # out of memory, for one: the next texts still get their answers
                with self.lock:
                    for key, *_ in jobs:
                        self.known.pop(key, None)
                for *_, future in jobs:
                    future.set_exception(error)
            else:
                for (*_, future), score in zip(jobs, scores):
                    future.set_result(score)

    def _scores(self, jobs):
        inputs = [(number, ids) for number, (_, kind, text, _) in enumerate(jobs)
                  for ids in windows(self.encode, kind, text, self.size)]
        inputs.sort(key=lambda item: -len(item[1]))  # inputs of like length share a pass, so little of it is padding
        scores, first = [-math.inf] * len(jobs), 0
        while first < len(inputs):
            part = inputs[first:first + max(1, BATCH // padded(len(inputs[first][1])))]
            first += len(part)
            for (number, _), score in zip(part, self.score([ids for _, ids in part]), strict=True):
                if not math.isfinite(score):
                    raise ValueError('The model gave no number.')
                scores[number] = max(scores[number], score)
        return scores


class Handler(BaseHTTPRequestHandler):
    timeout = 10  # seconds for the client to send its request

    def do_GET(self):
        if self.path == '/health':
            self._reply(200)
        else:
            self._reply(404, error='not_found')

    def do_POST(self):
        if self.path != '/check':
            return self._reply(404, error='not_found')
        try:
            length = int(self.headers.get('Content-Length', ''))
            if length < 0:
                raise ValueError
        except ValueError:
            return self._reply(411, error='length_required')
        if length > BODY:
            return self._reply(413, error='too_large')
        try:
            items = [(item['kind'], item['text']) for item in json.loads(self.rfile.read(length))['items']]
            if len(items) > ITEMS or not all(kind in KINDS and isinstance(text, str) for kind, text in items):
                raise ValueError
            futures = [self.server.engine.submit(kind, text) for kind, text in items]
        except (ValueError, KeyError, TypeError, RecursionError):
            return self._reply(400, error='bad_request')
        except queue.Full:
            return self._reply(503, error='busy')
        try:
            scores = [future.result(WAIT) for future in futures]
        except TimeoutError:
            return self._reply(503, error='busy')
        except Exception as error:
            self.log_error('The model failed: %s', type(error).__name__)
            return self._reply(500, error='model_failed')
        self._reply(200, scores=scores)

    def _reply(self, status, **fields):
        data = json.dumps({'model': self.server.engine.version, **fields}).encode()
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except ConnectionError:
            pass  # the client did not wait


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, engine):
        super().__init__(address, Handler)
        self.engine = engine


def version_of(base, adapter, size):
    """A name for the weights and the way they are asked. The computers keep the answers of one version."""
    digest = hashlib.sha256(json.dumps([KINDS, QUESTION, size, OVERLAP]).encode())
    for folder in filter(None, (base, adapter)):
        for path in sorted(folder.glob('*.safetensors')):
            with path.open('rb') as weights:
                digest.update(hashlib.file_digest(weights, 'sha256').digest())
    return f'{(adapter or base).name}-{digest.hexdigest()[:12]}'


def load(base, adapter):
    from fla.modules import l2norm
    from fla.ops.utils import cumsum
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    # The library tunes these again for every class of length and size of a batch. That takes longer than a client waits.
    l2norm.l2norm_fwd_kernel.keys = ['D']
    kernel = cumsum.chunk_local_cumsum_scalar_kernel.fn
    kernel.keys = [key for key in kernel.keys if key != 'B']
    tokenizer = AutoTokenizer.from_pretrained(base)
    model = AutoModelForSequenceClassification.from_pretrained(base, dtype=torch.bfloat16, attn_implementation='sdpa')
    model.config.use_cache = model.config.get_text_config().use_cache = False
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter).merge_and_unload()
    model = model.cuda().eval()

    def encode(text):
        return tokenizer.encode(text, add_special_tokens=False)

    @torch.inference_mode()
    def score(inputs):
        # Padding on the right changes a score by 0.03 on average (measured on 48 texts, 0.12 at most).
        width = padded(max(map(len, inputs)))
        ids = torch.tensor([i + [PAD] * (width - len(i)) for i in inputs], device='cuda')
        # The model reads from left to right and answers at the last token that is no padding: a mask only slows it.
        with torch.autocast('cuda', dtype=torch.bfloat16):
            logits = model(input_ids=ids, attention_mask=torch.ones_like(ids)).logits.float().double()
        return (logits[:, 1] - torch.logsumexp(logits[:, [0, 2]], 1)).tolist()  # contradiction, entailment, neutral

    return encode, score


def folder(text):
    path = Path(text).resolve()
    if not any(path.glob('*.safetensors')):
        raise argparse.ArgumentTypeError(f'no *.safetensors in {path}')
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--base', type=folder, required=True, help='folder of the released model')
    parser.add_argument('--adapter', type=folder, help='folder of the LoRA adapter')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=18480)
    parser.add_argument('--tokens', type=int, default=TOKENS, help='longest input of the model (default %(default)s)')
    options = parser.parse_args()
    if options.tokens < 2 * OVERLAP:
        parser.error(f'--tokens must be at least {2 * OVERLAP}')
    engine = Engine(version_of(options.base, options.adapter, options.tokens), *load(options.base, options.adapter),
                    options.tokens)
    engine.submit('skill', 'Run the tests.').result()  # the first pass is slow: do it before anybody waits
    with Server((options.host, options.port), engine) as server:
        print(f'{engine.version}: http://{options.host}:{server.server_port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
