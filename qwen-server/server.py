"""Loopback OpenAI origin. Only the two routes below are reachable through cloudflared."""
import asyncio
from contextlib import suppress
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time

import h11

from guard import FIELDS, PROFILES, Guard, SafetyStop, notify, preflight

LISTEN = ('127.0.0.1', 18471)
CHAT = b'/v1/chat/completions'
MODELS = b'/v1/models'
BODY_LIMIT = 256 * 1024
RESPONSE_LIMIT = 1024 * 1024
REQUEST_SECONDS = 250
HEARTBEAT = 15
SAFETY_EXIT = 3  # systemd RestartPreventExitStatus: a safety stop is never restarted automatically.
LATCH = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state') / 'agentproof-qwen/safety-stop'
JSON = b'application/json'
SSE = b'text/event-stream'
FIELDS_ALLOWED = {'model', 'messages', 'tools', 'tool_choice', 'parallel_tool_calls', 'store', 'n', 'user',
                  'stream', 'stream_options', 'temperature', 'top_p', 'stop', 'seed', 'frequency_penalty',
                  'presence_penalty', 'max_tokens', 'max_completion_tokens'}


class Rejected(Exception):
    def __init__(self, status, message):
        self.status = status
        self.message = message


def encode(value):
    return json.dumps(value, allow_nan=False, separators=(',', ':'), ensure_ascii=False).encode()


def completion(body, profile):
    try:
        data = json.loads(body.decode())
        if (not isinstance(data, dict) or data.keys() - FIELDS_ALLOWED or data.get('model') != profile.alias
                or data.get('n', 1) != 1 or data.pop('store', False) is not False
                or not isinstance(data.get('stream', False), bool)):
            raise ValueError
        # Reject media URLs, local paths and vendor extensions before llama.cpp sees them.
        messages = data.get('messages')
        if not isinstance(messages, list) or not messages:
            raise ValueError
        for message in messages:
            if not isinstance(message, dict) or message.get('role') not in (
                    'system', 'developer', 'user', 'assistant', 'tool'):
                raise ValueError
            content = message.get('content')
            if isinstance(content, list):
                if not all(isinstance(part, dict) and part.get('type') == 'text'
                           and isinstance(part.get('text'), str) for part in content):
                    raise ValueError
            elif not isinstance(content, str) and not (content is None and message.get('tool_calls')):
                raise ValueError
        if 'max_tokens' in data and 'max_completion_tokens' in data:
            raise ValueError
        limit = data.pop('max_completion_tokens', data.get('max_tokens', profile.tokens))
        if type(limit) is not int or limit < 1:
            raise ValueError
        data['max_tokens'] = min(profile.tokens, limit)
        if data.get('tools'):
            data['parallel_tool_calls'] = False
            stops = data.get('stop') or []
            if isinstance(stops, str):
                stops = [stops]
            if not isinstance(stops, list) or not all(isinstance(s, str) for s in stops):
                raise ValueError
            data['stop'] = [*stops, *profile.stops]
        data['n'] = 1
        return encode(data), data.get('stream', False)
    except (ValueError, RecursionError) as error:
        raise Rejected(400, 'Invalid or unsupported chat completion.') from error


async def events(reader, connection):
    while True:
        event = connection.next_event()
        if event is h11.NEED_DATA:
            connection.receive_data(await reader.read(16384))
        elif isinstance(event, h11.EndOfMessage):
            return
        elif isinstance(event, (h11.Request, h11.Response, h11.Data)):
            yield event
        else:
            raise ConnectionError


async def request(reader, connection, profile):
    body = bytearray()
    async for event in events(reader, connection):
        if isinstance(event, h11.Request):
            route = event.method, event.target
            if route not in ((b'GET', MODELS), (b'POST', CHAT)):
                raise Rejected(404, 'Route not available.')
            headers = dict(event.headers)
            if (b'origin' in headers or b'content-encoding' in headers or b'expect' in headers
                    or (event.target == CHAT and headers.get(b'content-type', b'').split(b';')[0].lower() != JSON)):
                raise Rejected(400, 'Unsupported request headers.')
            if int(headers.get(b'content-length', 0)) > BODY_LIMIT:
                raise Rejected(413, 'Request too large.')
        else:
            if len(body) + len(event.data) > BODY_LIMIT:
                raise Rejected(413, 'Request too large.')
            body.extend(event.data)
    if route[1] == MODELS:
        if body:
            raise Rejected(400, 'Expected an empty request.')
        return None
    return completion(body, profile)


class Reply:
    def __init__(self, writer, connection):
        self.writer = writer
        self.connection = connection
        self.streaming = False

    def begin(self, status, mime):
        headers = [(b'Content-Type', mime), (b'Cache-Control', b'no-store, no-transform'),
                   (b'Connection', b'close'), (b'X-Accel-Buffering', b'no')]
        self.streaming = mime == SSE
        self.writer.write(self.connection.send(h11.Response(status_code=status, headers=headers)))

    async def write(self, data):
        self.writer.write(self.connection.send(h11.Data(data=data)))
        await self.writer.drain()

    async def finish(self):
        if self.streaming:
            await self.write(b'data: [DONE]\n\n')
        self.writer.write(self.connection.send(h11.EndOfMessage()))
        await self.writer.drain()

    async def error(self, status, message):
        payload = encode({'error': {'message': message, 'type': 'invalid_request_error' if status < 500
                                    else 'server_error', 'code': status}})
        if self.streaming:
            await self.write(b'data: ' + payload + b'\n\n')
        else:
            self.begin(status, JSON)
            await self.write(payload)


async def backend(path, body, reply=None):
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        connection = h11.Connection(h11.CLIENT)
        method, target = (b'GET', b'/health') if reply is None else (b'POST', CHAT)
        headers = [(b'Host', b'localhost'), (b'Content-Type', JSON), (b'Connection', b'close'),
                   (b'Content-Length', str(len(body)).encode())]
        writer.write(connection.send(h11.Request(method=method, target=target, headers=headers)))
        writer.write(connection.send(h11.Data(data=body)))
        writer.write(connection.send(h11.EndOfMessage()))
        await writer.drain()
        pending = bytearray()
        size = 0
        async for event in events(reader, connection):
            if isinstance(event, h11.Response):
                if reply is None:
                    return event.status_code
                if event.status_code != 200:
                    raise Rejected(400 if event.status_code < 500 else 502, 'Model rejected the request.')
                continue
            size += len(event.data)
            if size > RESPONSE_LIMIT:
                raise Rejected(502, 'Model response too large.')
            pending.extend(event.data)
            if reply.streaming:
                # Reframe whole data lines so a heartbeat can never split a JSON delta.
                while (end := pending.find(b'\n')) >= 0:
                    line = pending[:end].rstrip(b'\r')
                    del pending[:end + 1]
                    if line.startswith(b'data:'):
                        if line[5:].strip() == b'[DONE]':
                            return
                        await reply.write(bytes(line) + b'\n\n')
        if reply.streaming or not pending:
            raise Rejected(502, 'Incomplete model response.')
        reply.begin(200, JSON)
        await reply.write(bytes(pending))
    finally:
        writer.close()


async def generate(guard, body, reply):
    while guard.process is not None and guard.process.poll() is None:
        try:
            status = await backend(guard.path, b'')
        except (FileNotFoundError, ConnectionRefusedError):
            status = 503  # The socket is created during worker startup.
        if status == 200:
            await backend(guard.path, body, reply)
            return
        if status != 503:
            break
        await asyncio.sleep(0.25)
    raise Rejected(503, 'Model unavailable.')


async def warm(guard, ready):
    """Load a resident model before the first request, as soon as the GPU is cool and quiet."""
    await ready.wait()
    if not guard.cool:
        print('Waiting for another GPU load to end.', flush=True)
    while not guard.acquire():
        await asyncio.sleep(0.25)
    started = time.monotonic()
    completed = False
    try:
        while guard.process is not None and guard.process.poll() is None:
            with suppress(OSError, h11.ProtocolError):
                if await backend(guard.path, b'') == 200:
                    completed = True
                    print(f'{guard.profile.alias} loaded in {time.monotonic() - started:.0f} s.', flush=True)
                    return
            await asyncio.sleep(0.25)
    finally:
        guard.release(completed)


async def chat(guard, body, streaming, reply):
    while guard.busy and guard.profile.resident:
        await asyncio.sleep(0.05)
    if not guard.acquire():
        raise Rejected(429, 'Model busy, cooling down or rate limited.')
    completed = False
    try:
        async with asyncio.timeout(min(REQUEST_SECONDS, guard.deadline - time.monotonic())):
            if streaming:
                reply.begin(200, SSE)
                await reply.write(b': loading\n\n')
            task = asyncio.create_task(generate(guard, body, reply))
            try:
                while streaming and not (await asyncio.wait({task}, timeout=HEARTBEAT))[0]:
                    await reply.write(b': waiting\n\n')
                await task
                completed = True
            finally:
                if not task.done():
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
    except TimeoutError as error:
        raise Rejected(504, 'Generation deadline reached.') from error
    except (OSError, h11.ProtocolError) as error:
        raise Rejected(502, 'Model connection lost.') from error
    finally:
        guard.release(completed)


class Origin:
    def __init__(self, guard):
        self.guard = guard
        self.connections = 0

    async def handle(self, reader, writer):
        if self.connections >= 16:
            writer.close()
            return
        self.connections += 1
        reply = Reply(writer, h11.Connection(h11.SERVER))
        try:
            try:
                async with asyncio.timeout(10):
                    payload = await request(reader, reply.connection, self.guard.profile)
                if payload is None:
                    reply.begin(200, JSON)
                    await reply.write(encode({'object': 'list', 'data': [
                        {'object': 'model', 'id': self.guard.profile.alias, 'created': 0, 'owned_by': 'Qwen'}]}))
                else:
                    await chat(self.guard, *payload, reply)
            except Rejected as error:
                async with asyncio.timeout(5):
                    await reply.error(error.status, error.message)
                if error.status == 413:
                    # Discard the unread body briefly so the client sees 413 instead of a reset.
                    async with asyncio.timeout(5):
                        await reply.finish()
                    with suppress(TimeoutError):
                        async with asyncio.timeout(2):
                            while await reader.read(65536):
                                pass
                    return
            async with asyncio.timeout(5):
                await reply.finish()
        except (OSError, h11.ProtocolError, TimeoutError):
            # Never log a raw request line, header, prompt or worker error body.
            pass
        finally:
            self.connections -= 1
            writer.close()

    async def listen(self, ready):
        await ready.wait()
        async with await asyncio.start_server(self.handle, *LISTEN) as server:
            notify(b'READY=1')
            print('Guard active. Listening on http://127.0.0.1:18471/v1', flush=True)
            await server.serve_forever()


async def main(profile):
    if LATCH.exists():
        raise SafetyStop(f'Safety stop latched: {LATCH.read_text().strip()} Inspect the GPU, then run '
                         'pixi run --manifest-path qwen-server/pixi.toml recover.')
    temperatures = preflight(profile)
    ready = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    with tempfile.TemporaryDirectory(prefix='qwen-', dir='/tmp') as directory:
        guard = Guard(Path(directory) / 'worker.sock', profile)
        monitor = await asyncio.create_subprocess_exec(
            '/usr/bin/nvidia-smi', '--query-gpu=timestamp,' + FIELDS, '--format=csv,noheader,nounits',
            '-lms', '250', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            tasks = [guard.monitor(monitor.stdout, temperatures, ready), Origin(guard).listen(ready)]
            if profile.resident:
                tasks.append(warm(guard, ready))
            await asyncio.gather(*tasks)
        finally:
            guard.unload()
            if monitor.returncode is None:
                with suppress(ProcessLookupError):
                    monitor.kill()
            await monitor.wait()


def latch(message):
    LATCH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not LATCH.exists():
        LATCH.write_text(f'{time.strftime("%Y-%m-%dT%H:%M:%S%z")} {message}\n')


def recover():
    LATCH.unlink(missing_ok=True)
    print('Safety latch cleared. Start the origin again to resume service.')


if __name__ == '__main__':
    if sys.argv[1:] == ['--recover']:
        recover()
        raise SystemExit(0)
    try:
        asyncio.run(main(PROFILES[sys.argv[1] if len(sys.argv) > 1 else 'office']))
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    except SafetyStop as error:
        latch(str(error))
        print(f'SAFETY STOP: {error}', file=sys.stderr, flush=True)
        raise SystemExit(SAFETY_EXIT) from None
