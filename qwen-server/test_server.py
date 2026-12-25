"""Deterministic CPU-only tests with a fake llama-server and fake nvidia-smi telemetry."""
import asyncio
import contextlib
import dataclasses
from datetime import datetime
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import h11

import guard
import install_service
import server

SECRET = 'cf-secret-value-never-logged'


class FakeProcess:
    def __init__(self, server_task, writers):
        self.server_task = server_task
        self.writers = writers
        self.alive = True

    def poll(self):
        return None if self.alive else -9

    def kill(self):
        # Like SIGKILL: the listener and every open connection die at once.
        self.alive = False
        self.server_task.cancel()
        for writer in self.writers:
            writer.transport.abort()

    def wait(self, timeout=None):
        return -9


class FakeWorker:
    """Speaks the subset of the llama-server HTTP API the origin uses, on a Unix socket."""

    def __init__(self, delay=0.0, stream_chunks=3, payload_size=0, hang=False):
        self.delay = delay
        self.stream_chunks = stream_chunks
        self.payload_size = payload_size
        self.hang = hang
        self.bodies = []
        self.headers = []
        self.starts = 0
        self.processes = []
        self.writers = set()

    def start(self, profile, path):
        self.starts += 1
        task = asyncio.get_running_loop().create_task(self.serve(path))
        process = FakeProcess(task, self.writers)
        self.processes.append(process)
        return process

    async def serve(self, path):
        async with await asyncio.start_unix_server(self.handle, path) as unix:
            await unix.serve_forever()

    async def handle(self, reader, writer):
        connection = h11.Connection(h11.SERVER)
        body = bytearray()
        request = None
        self.writers.add(writer)
        try:
            while True:
                event = connection.next_event()
                if event is h11.NEED_DATA:
                    connection.receive_data(await reader.read(65536))
                elif isinstance(event, h11.Request):
                    request = event
                elif isinstance(event, h11.Data):
                    body.extend(event.data)
                elif isinstance(event, h11.EndOfMessage):
                    break
            if request.target == b'/health':
                await self.respond(writer, connection, b'application/json', [b'{"status":"ok"}'])
                return
            self.headers.append(dict(request.headers))
            data = json.loads(body)
            self.bodies.append(data)
            if self.hang:
                await asyncio.sleep(3600)
            await asyncio.sleep(self.delay)
            if data.get('stream'):
                chunks = [b'data: ' + json.dumps({'choices': [{'delta': {'content': f'tok{i}'}}]}).encode()
                          + b'\n\n' for i in range(self.stream_chunks)] + [b'data: [DONE]\n\n']
                await self.respond(writer, connection, b'text/event-stream', chunks)
            else:
                text = 'x' * self.payload_size
                await self.respond(writer, connection, b'application/json', [json.dumps(
                    {'choices': [{'message': {'role': 'assistant', 'content': text or 'hello'}}]}).encode()])
        except ConnectionError:
            pass  # The origin dropped the request.
        finally:
            self.writers.discard(writer)
            writer.close()

    @staticmethod
    async def respond(writer, connection, mime, chunks):
        writer.write(connection.send(h11.Response(status_code=200, headers=[(b'Content-Type', mime)])))
        for chunk in chunks:
            writer.write(connection.send(h11.Data(data=chunk)))
            await writer.drain()
        writer.write(connection.send(h11.EndOfMessage()))
        await writer.drain()


def sample(average=30.0, instant=30.0, gpu=40.0, limit=200.0, stamp=None):
    stamp = datetime.fromtimestamp(time.time() if stamp is None else stamp)
    text = f'{stamp:%Y/%m/%d %H:%M:%S.%f}, {average}, {instant}, {limit}, {gpu}\n'
    return text.encode('ascii')


class Harness(unittest.IsolatedAsyncioTestCase):
    worker_options = {}
    profile = guard.OFFICE

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.cpu = root / 'temp1_input'
        self.cpu.write_text('40000\n')
        self.worker = FakeWorker(**self.worker_options)
        self.guard = guard.Guard(root / 'worker.sock', self.profile, self.worker.start)
        self.telemetry = asyncio.StreamReader()
        self.reading = {}
        self.feeding = asyncio.create_task(self.feed())
        ready = asyncio.Event()
        self.monitor = asyncio.create_task(self.guard.monitor(self.telemetry, [self.cpu], ready))
        await asyncio.wait_for(ready.wait(), 5)
        self.origin = server.Origin(self.guard)
        self.listener = await asyncio.start_server(self.origin.handle, '127.0.0.1', 0)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def feed(self):
        while True:
            if self.reading.get('stop'):
                await asyncio.sleep(3600)
            self.telemetry.feed_data(sample(**self.reading.get('values', {})))
            await asyncio.sleep(0.1)

    async def asyncTearDown(self):
        self.listener.close()
        self.feeding.cancel()
        self.monitor.cancel()
        for task in (self.feeding, self.monitor):
            with contextlib.suppress(asyncio.CancelledError, guard.SafetyStop):
                await task
        self.guard.unload()
        self.tmp.cleanup()

    async def call(self, method, target, body=None, headers=(), content_type='application/json'):
        reader, writer = await asyncio.open_connection('127.0.0.1', self.port)
        payload = b'' if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        lines = [f'{method} {target} HTTP/1.1', 'Host: 127.0.0.1', 'Connection: close']
        if method == 'POST':
            lines += [f'Content-Type: {content_type}', f'Content-Length: {len(payload)}']
        lines += [f'{k}: {v}' for k, v in headers]
        writer.write(('\r\n'.join(lines) + '\r\n\r\n').encode() + payload)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), 10)
        writer.close()
        head, _, rest = raw.partition(b'\r\n\r\n')
        status = int(head.split(b' ', 2)[1])
        connection = h11.Connection(h11.CLIENT)
        connection.send(h11.Request(method=method, target=target, headers=[('Host', 'x')]))
        connection.receive_data(raw)
        connection.receive_data(b'')
        response, data = None, bytearray()
        while True:
            event = connection.next_event()
            if isinstance(event, h11.Response):
                response = event
            elif isinstance(event, h11.Data):
                data.extend(event.data)
            elif isinstance(event, (h11.EndOfMessage, h11.ConnectionClosed)) or event is h11.NEED_DATA:
                break
        self.assertEqual(response.status_code, status)
        return status, dict(response.headers), bytes(data)

    @staticmethod
    def chat(**extra):
        return {'model': 'qwen2.5-7b', 'messages': [{'role': 'user', 'content': 'hi'}], **extra}


class Routes(Harness):
    async def test_models(self):
        status, _, body = await self.call('GET', '/v1/models')
        self.assertEqual(status, 200)
        self.assertEqual([m['id'] for m in json.loads(body)['data']], ['qwen2.5-7b'])
        self.assertEqual(self.worker.starts, 0, 'listing models must not load the GPU model')

    async def test_only_two_routes(self):
        for method, target in (('GET', '/health'), ('GET', '/v1/chat/completions'), ('POST', '/v1/models'),
                               ('POST', '/v1/completions'), ('POST', '/v1/embeddings'), ('GET', '/'),
                               ('GET', '/props'), ('POST', '/slots'), ('GET', '/v1/models/../health')):
            status, _, _ = await self.call(method, target, body={} if method == 'POST' else None)
            self.assertEqual(status, 404, (method, target))
        self.assertEqual(self.worker.starts, 0)

    async def test_non_streaming_chat_and_token_cap(self):
        status, headers, body = await self.call('POST', '/v1/chat/completions', self.chat(max_tokens=100000))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['choices'][0]['message']['content'], 'hello')
        self.assertEqual(self.worker.bodies[0]['max_tokens'], 256)
        self.assertEqual(headers[b'cache-control'], b'no-store, no-transform')

    async def test_tool_requests_are_serial_even_when_client_opts_into_parallel_calls(self):
        tools = [{'type': 'function', 'function': {'name': 'bash', 'parameters': {'type': 'object'}}}]
        for options, stops in (({}, []), ({'parallel_tool_calls': True, 'stop': 'end'}, ['end']),
                               ({'stop': ['a', 'b']}, ['a', 'b'])):
            status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat(tools=tools, **options))
            self.assertEqual(status, 200)
            request = self.worker.bodies[-1]
            self.assertEqual(request['tools'], tools)
            self.assertIs(request['parallel_tool_calls'], False)
            self.assertEqual(request['stop'], [*stops, '\n<tool_call>'])

    async def test_invalid_requests(self):
        for body in (self.chat(model='other'), self.chat(n=2), self.chat(grammar='x'),
                     {'model': 'qwen2.5-7b', 'messages': [{'role': 'user', 'content': [
                         {'type': 'image_url', 'image_url': {'url': 'file:///etc/shadow'}}]}]},
                     self.chat(max_tokens=0), b'not json'):
            status, _, _ = await self.call('POST', '/v1/chat/completions', body)
            self.assertEqual(status, 400, body)
        status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat(), content_type='text/plain')
        self.assertEqual(status, 400)
        self.assertEqual(self.worker.bodies, [])

    async def test_body_cap(self):
        big = self.chat(messages=[{'role': 'user', 'content': 'a' * (server.BODY_LIMIT + 1)}])
        status, _, _ = await self.call('POST', '/v1/chat/completions', big)
        self.assertEqual(status, 413)
        self.assertEqual(self.worker.starts, 0)

    async def test_credentials_are_not_logged_or_forwarded(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat(), headers=[
                ('Authorization', f'Bearer {SECRET}'), ('Cf-Access-Client-Secret', SECRET),
                ('Cf-Access-Client-Id', SECRET)])
            await self.call('GET', '/nope', headers=[('Authorization', f'Bearer {SECRET}')])
        self.assertEqual(status, 200)
        self.assertNotIn(SECRET, out.getvalue() + err.getvalue())
        forwarded = b''.join(k + v for k, v in self.worker.headers[0].items())
        self.assertNotIn(SECRET.encode(), forwarded)
        self.assertNotIn(b'authorization', self.worker.headers[0])


class Streaming(Harness):
    worker_options = {'delay': 0.5}

    async def test_headers_flushed_early_with_heartbeats(self):
        with mock.patch.object(server, 'HEARTBEAT', 0.1):
            reader, writer = await asyncio.open_connection('127.0.0.1', self.port)
            body = json.dumps(self.chat(stream=True)).encode()
            writer.write(b'POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n'
                         + f'Content-Length: {len(body)}\r\n\r\n'.encode() + body)
            await writer.drain()
            started = time.monotonic()
            first = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 2)
            self.assertLess(time.monotonic() - started, 0.4, 'headers must flush before the first token')
            self.assertIn(b'text/event-stream', first)
            rest = await asyncio.wait_for(reader.read(), 5)
            writer.close()
        self.assertIn(b': loading', rest)
        self.assertGreaterEqual(rest.count(b': waiting'), 2)
        self.assertEqual(rest.count(b'"content": "tok'), 3)
        self.assertEqual(rest.count(b'data: [DONE]'), 1)
        self.assertLess(rest.find(b': waiting'), rest.find(b'tok0'))

    async def test_one_generation_at_a_time(self):
        first = asyncio.create_task(self.call('POST', '/v1/chat/completions', self.chat()))
        await asyncio.sleep(0.2)
        started = time.monotonic()
        status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat())
        self.assertEqual(status, 429)
        self.assertLess(time.monotonic() - started, 0.3)
        self.assertEqual((await first)[0], 200)
        self.assertEqual(len(self.worker.bodies), 1)

    async def test_per_minute_rate_limit(self):
        with mock.patch.object(guard, 'PER_MINUTE', 2):
            results = [(await self.call('POST', '/v1/chat/completions', self.chat()))[0] for _ in range(3)]
        self.assertEqual(results, [200, 200, 429])

    async def test_idle_unload_and_on_demand_reload(self):
        with mock.patch.object(guard, 'IDLE', 0.3), mock.patch.object(guard, 'COOLDOWN', 0):
            self.assertEqual((await self.call('POST', '/v1/chat/completions', self.chat()))[0], 200)
            self.assertIsNotNone(self.guard.process)
            await asyncio.sleep(0.8)
            self.assertIsNone(self.guard.process)
            self.assertFalse(self.worker.processes[0].alive)
            self.assertFalse(self.guard.path.exists())
            await asyncio.sleep(0.5)  # Telemetry must re-accumulate after an unload.
            self.assertEqual((await self.call('POST', '/v1/chat/completions', self.chat()))[0], 200)
        self.assertEqual(self.worker.starts, 2)


class Limits(Harness):
    worker_options = {'payload_size': 4096}

    async def test_response_cap(self):
        with mock.patch.object(server, 'RESPONSE_LIMIT', 1024):
            status, _, body = await self.call('POST', '/v1/chat/completions', self.chat())
        self.assertEqual(status, 502)
        self.assertNotIn(b'xxxx', body)
        self.assertIsNone(self.guard.process, 'a failed generation unloads the model')


class Deadline(Harness):
    worker_options = {'hang': True}

    async def test_request_deadline(self):
        with mock.patch.object(server, 'REQUEST_SECONDS', 0.5):
            status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat())
        self.assertEqual(status, 504)
        self.assertIsNone(self.guard.process)
        self.assertFalse(self.guard.busy)


class SafetyGuard(Harness):
    worker_options = {'delay': 5}

    async def assert_tripped(self, message):
        with self.assertRaisesRegex(guard.SafetyStop, message):
            await asyncio.wait_for(self.monitor, 5)
        self.assertTrue(self.guard.failed)
        self.assertIsNone(self.guard.process)
        self.assertTrue(all(not p.alive for p in self.worker.processes))
        status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat())
        self.assertEqual(status, 429, 'a tripped guard refuses all work until recovery')

    async def test_power_trip_kills_model_and_latches(self):
        pending = asyncio.create_task(self.call('POST', '/v1/chat/completions', self.chat()))
        await asyncio.sleep(0.3)
        self.assertIsNotNone(self.guard.process)
        self.reading['values'] = {'average': guard.AVERAGE_TRIP + 1}
        await self.assert_tripped('Power or temperature')
        self.assertNotEqual((await pending)[0], 200)
        self.reading['values'] = {}
        await asyncio.sleep(0.3)
        self.assertFalse(self.guard.acquire())

    async def test_busy_gpu_refuses_to_load_without_latching(self):
        async def request_at(watts):
            self.reading['values'] = {'average': watts}
            # Allow for a sample already in flight when the reading changes.
            target = max(4, self.guard.samples + 2)
            async with asyncio.timeout(2):
                while self.guard.samples < target:
                    if self.monitor.done():
                        await self.monitor
                    await asyncio.sleep(0.01)
            status, _, _ = await self.call('POST', '/v1/chat/completions', self.chat())
            return status

        self.worker.delay = 0
        self.assertEqual(await request_at(guard.START_POWER + 1), 429)
        self.assertEqual(self.worker.starts, 0)
        self.assertEqual(await request_at(100), 200)
        self.assertEqual(await request_at(guard.POWER_LIMIT), 200)
        self.assertEqual(self.worker.starts, 1)
        self.guard.unload()
        # The power average may still include the loaded second.
        self.assertEqual(await request_at(guard.START_POWER + 1), 429)
        self.assertEqual(self.worker.starts, 1)
        self.assertEqual(await request_at(100), 200)
        self.assertEqual(self.worker.starts, 2)

    async def test_temperature_trip(self):
        self.reading['values'] = {'gpu': guard.GPU_TRIP}
        await self.assert_tripped('Power or temperature')

    async def test_stale_timestamp_fails_closed(self):
        self.reading['values'] = {'stamp': time.time() - 5}
        await self.assert_tripped('Stale')

    async def test_silent_telemetry_fails_closed(self):
        self.reading['stop'] = True
        await self.assert_tripped('No live GPU or CPU telemetry')


class Thresholds(unittest.TestCase):
    def test_hardware_profile_is_pinned(self):
        with tempfile.TemporaryDirectory() as directory:
            cpu = Path(directory) / 'temp1_input'
            cpu.write_text('40000\n')
            self.assertFalse(guard.check(sample(average=201.0, instant=250.0, gpu=74.0), [cpu])[1])
            for values in ({'average': 221.0}, {'instant': 281.0}, {'gpu': 83.0}, {'limit': 201.0}):
                with self.assertRaises(guard.SafetyStop):
                    guard.check(sample(**values), [cpu])
            self.assertTrue(guard.check(sample(average=149.0, gpu=74.0), [cpu])[1])
            for values in ({'average': 150.0}, {'gpu': 75.0}):
                self.assertFalse(guard.check(sample(**values), [cpu])[1])
            cpu.write_text('84000\n')
            self.assertTrue(guard.check(sample(), [cpu])[1])
            cpu.write_text('85000\n')
            with self.assertRaises(guard.SafetyStop):
                guard.check(sample(), [cpu])
        with mock.patch.object(guard.subprocess, 'Popen') as popen:
            guard.launch(guard.OFFICE, Path('/tmp/worker.sock'))
        command = list(map(str, popen.call_args.args[0]))
        for flag, value in (('--gpu-layers', '20'), ('--ubatch-size', '32'), ('--ctx-size', '4096'),
                            ('--predict', '256'), ('--alias', 'qwen2.5-7b')):
            self.assertEqual(command[command.index(flag) + 1], value)
        self.assertIn('--no-op-offload', command)
        self.assertEqual(server.LISTEN, ('127.0.0.1', 18471))


    def test_operator_problems_exit_without_the_safety_latch(self):
        with tempfile.NamedTemporaryFile() as file:
            path = Path(file.name)
            profile = dataclasses.replace(guard.DEMO, server=path, models=(path,), memory=15000)
            for state, message in (('240.00, 24000', 'sudo nvidia-smi -pl 200'), ('200.00, 14999', '14999 MiB are free')):
                with (mock.patch.object(guard.subprocess, 'check_output',
                                        return_value=f'NVIDIA GeForce RTX 3090, {state}\n'),
                      self.assertRaisesRegex(SystemExit, message)):
                    guard.preflight(profile)


class Resident(Harness):
    profile = guard.DEMO
    worker_options = {'delay': 0.3}

    def ask(self):
        return self.call('POST', '/v1/chat/completions', self.chat(
            model=guard.DEMO.alias, max_tokens=9999, tools=[{'type': 'function', 'function': {'name': 'bash'}}]))

    async def test_requests_wait_for_the_loaded_model_and_never_unload_it(self):
        ready = asyncio.Event()
        ready.set()
        warm = asyncio.create_task(server.warm(self.guard, ready))
        with (mock.patch.object(guard, 'IDLE', 0), mock.patch.object(guard, 'BURST', 0),
              mock.patch.object(guard, 'PER_MINUTE', 1), contextlib.redirect_stdout(io.StringIO())):
            results = await asyncio.gather(self.ask(), self.ask(), self.ask())
            await asyncio.sleep(0.3)
        await warm
        self.assertEqual([status for status, _, _ in results], [200, 200, 200])
        self.assertEqual(self.worker.starts, 1)
        self.assertIsNotNone(self.guard.process)
        # Qwen3 separates text from a call with a newline: the stop string of Qwen2.5 would cut the call.
        self.assertEqual((self.worker.bodies[0]['stop'], self.worker.bodies[0]['max_tokens']), ([], 2048))

    async def test_abandoned_request_does_not_unload_the_model(self):
        with mock.patch.object(server, 'REQUEST_SECONDS', 0.1):
            self.assertEqual((await self.ask())[0], 504)
        self.assertEqual((await self.ask())[0], 200)
        self.assertEqual(self.worker.starts, 1)


class ServiceContract(unittest.TestCase):
    def test_latched_safety_stop_exits_3_until_recovered(self):
        with tempfile.TemporaryDirectory() as state:
            env = {**os.environ, 'XDG_STATE_HOME': state}
            latch = Path(state) / 'agentproof-qwen/safety-stop'
            latch.parent.mkdir()
            latch.write_text('test trip\n')
            script = Path(server.__file__).resolve()
            run = subprocess.run([sys.executable, '-E', '-s', script], env=env, capture_output=True,
                                 text=True, timeout=20)
            self.assertEqual(run.returncode, server.SAFETY_EXIT)
            self.assertIn('Safety stop latched', run.stderr)
            recovered = subprocess.run([sys.executable, '-E', '-s', script, '--recover'], env=env,
                                       capture_output=True, text=True, timeout=20)
            self.assertEqual(recovered.returncode, 0)
            self.assertFalse(latch.exists())

    def test_unit_never_restarts_after_safety_stop(self):
        text = install_service.unit(Path('/opt/p y/python'), Path('/opt/q%/server.py'))
        self.assertIn('RestartPreventExitStatus=3 SIGKILL', text)
        self.assertIn('ExecStart=:"/opt/p y/python" -E -s -u "/opt/q%%/server.py"', text)
        self.assertNotIn('Restart=always', text)


if __name__ == '__main__':
    unittest.main()
