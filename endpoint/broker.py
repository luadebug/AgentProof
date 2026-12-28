"""Trusted, single-session inference boundary. Never mount this file or its config in the workspace."""
import contextlib
import functools
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
import ssl
import stat
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyzer
import locations
import outgoing
if sys.platform == 'win32':
    import winfiles
    import winipc
else:
    import fcntl

SYSTEM = locations.SYSTEM / 'connections.json'
ADMIN_UID = 'S-1-5-32-544' if sys.platform == 'win32' else 0
USER = locations.user_config()
PROFILE_KEYS = {'id', 'name', 'host', 'port', 'model', 'auth'}
CREDENTIALS = {'cloudflare': {'clientId', 'clientSecret'}, 'bearer': {'token'}, 'local': set()}
MODEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,191}')
MODELS = '/v1/models'
CHAT = '/v1/chat/completions'
MAX_BODY = 1024 * 1024
MAX_RESPONSE = 4 * 1024 * 1024
PROBE_TIMEOUT = 10
CHAT_TIMEOUT = 270
# Well-known credential formats. Generic words such as "token" or "password" are deliberately absent:
# ordinary source code mentions them constantly, and a false positive blocks the whole conversation.
PROTECTED = [(kind, re.compile(pattern, re.ASCII)) for kind, pattern in (
    ('private key', r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----'),
    ('AWS access key', r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    ('GitHub token', r'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})'),
    ('GitLab token', r'\bglpat-[A-Za-z0-9_-]{20,}'),
    ('Slack token', r'\bxox[abprs]-[A-Za-z0-9-]{10,}'),
    ('API secret key', r'\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}'),
    ('Google API key', r'\bAIza[0-9A-Za-z_-]{35}'),
    ('Stripe key', r'\b[rs]k_live_[0-9A-Za-z]{16,}'),
    ('JSON Web Token', r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
    ('Cloudflare Access secret', r'(?i:cf-access-client-secret)["\']?\s*[:=]\s*["\']?[A-Za-z0-9]{16,}'),
)]
# Profile secrets shorter than this cannot be searched for without blocking ordinary text.
SECRET_SCAN_MIN = 8
# Fields of the chat request that the broker forwards after validation.
CHAT_FIELDS = {'model', 'messages', 'tools', 'tool_choice', 'parallel_tool_calls', 'stream', 'stream_options',
               'temperature', 'top_p', 'stop', 'max_tokens', 'max_completion_tokens', 'n', 'seed',
               'presence_penalty', 'frequency_penalty'}
# Client hints that the approved server does not accept. omp sends some of them; they carry no content.
CHAT_HINTS = {'store', 'user', 'preserve_thinking', 'enable_thinking', 'chat_template_kwargs', 'prompt_cache_key',
              'prompt_cache_options', 'reasoning_effort', 'service_tier', 'top_k', 'min_p', 'repetition_penalty'}


class Refused(ValueError):
    """Only fixed public messages may leave the broker."""


class Blocked(Refused):
    """A chat request the agent must not send. The message is returned to the agent verbatim."""


def require(condition, message='Недопустимый формат данных.'):
    if not condition:
        raise Refused(message)


def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj)
        obj[key] = value
    return obj


def parse(data):
    def number(text):
        n = float(text)
        require(math.isfinite(n))
        return n
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique,
                      parse_float=number, parse_constant=number)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode()


def secure_dir(path, managed=False):
    if sys.platform == 'win32':
        require(winfiles.secure(path, ADMIN_UID if managed else locations.account(), managed, directory=True),
                'Проверьте владельца и права каталога AgentProof.')
        return
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == (ADMIN_UID if managed else os.getuid())
            and (not info.st_mode & 0o022 if managed else stat.S_IMODE(info.st_mode) == 0o700),
            'Проверьте владельца и права каталога AgentProof.')


def user_dir(create=False):
    require(USER.is_absolute())
    if sys.platform == 'win32':
        for ancestor in (USER, *USER.parents):
            require(not os.path.lexists(ancestor / '.git'), 'Настройки нельзя хранить в репозитории.')
        if create:
            if not USER.exists():
                USER.mkdir(parents=True)
                winfiles.private(USER)
        secure_dir(USER)
        return
    parent = USER.parent.resolve()
    for ancestor in (USER, parent, *parent.parents):
        require(not os.path.lexists(ancestor / '.git'), 'Настройки нельзя хранить в репозитории.')
        try:
            info = ancestor.stat()
        except FileNotFoundError:
            continue
        require(info.st_uid in (0, os.getuid()) and
                (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                'Небезопасный каталог настроек.')
    if create:
        USER.mkdir(mode=0o700, parents=True, exist_ok=True)
    secure_dir(USER)


def read_json(path, managed=False):
    if sys.platform == 'win32':
        require(winfiles.secure(path, ADMIN_UID if managed else locations.account(), managed),
                'Проверьте владельца и права файла настроек.')
        data = winfiles.read_bytes(path, MAX_BODY + 1)
        require(len(data) <= MAX_BODY)
        return parse(data)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == (ADMIN_UID if managed else os.getuid())
                and (not info.st_mode & 0o022 if managed else stat.S_IMODE(info.st_mode) == 0o600),
                'Проверьте владельца и права файла настроек.')
        data = f.read(MAX_BODY + 1)
    require(len(data) <= MAX_BODY)
    return parse(data)


def save(path, obj):
    data = encode(obj)
    require(len(data) <= MAX_BODY)
    fd, tmp = tempfile.mkstemp(dir=USER)
    try:
        if sys.platform == 'win32':
            winfiles.private(tmp)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def validate(profile, discovery=False):
    expected = PROFILE_KEYS - {'model'} if discovery else PROFILE_KEYS
    require(isinstance(profile, dict) and profile.keys() == expected)
    require(all(isinstance(profile[k], str) for k in expected - {'port'}))
    require(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', profile['id']))
    # Its keys file is the one the analysis model gets its copy of the keys in.
    require(profile['id'] != analyzer.PROFILE, 'Идентификатор analyzer занят ключами модели анализа. Выберите другой.')
    require(0 < len(profile['name'].strip()) <= 128 and profile['name'].isprintable())
    if not discovery:
        require(MODEL.fullmatch(profile['model']), 'Проверьте название модели.')
    require(type(profile['port']) is int and 1 <= profile['port'] <= 65535, 'Неверный порт.')
    host, auth = profile['host'], profile['auth']
    require(auth in CREDENTIALS)
    if auth == 'local':
        require(host == '127.0.0.1', 'Без TLS разрешён только адрес 127.0.0.1.')
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        require(0 < len(host) <= 253 and not labels[-1].isdigit()
                and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                        for label in labels) and (auth != 'cloudflare' or len(labels) > 1),
                'Укажите имя хоста без схемы, порта и пути.')
    else:
        require(auth == 'bearer' and '%' not in host and not address.is_unspecified
                and not address.is_multicast, 'Проверьте адрес сервера.')


def profiles():
    # Only ENOENT selects user mode. A broken link, denied read or malformed policy is fatal.
    try:
        SYSTEM.lstat()
    except FileNotFoundError:
        managed = False
        path = USER / 'connections.json'
        try:
            user_dir()
            path.lstat()
        except FileNotFoundError:
            return False, {}
    else:
        managed = True
        path = SYSTEM
        secure_dir(path.parent, managed=True)
    doc = read_json(path, managed)
    require(isinstance(doc, dict) and doc.keys() == {'profiles'} and isinstance(doc['profiles'], list))
    result = {}
    for profile in doc['profiles']:
        validate(profile)
        require(profile['id'] not in result)
        result[profile['id']] = profile
    return managed, result


def credentials(profile, supplied=None, *, persist=False):
    names = CREDENTIALS[profile['auth']]
    path = USER / (profile['id'] + '.credentials.json')
    binding = {key: profile[key] for key in ('host', 'port', 'auth')}
    # An empty field means "keep the saved value"; the desktop never receives secrets to send them back.
    supplied = {key: value for key, value in (supplied or {}).items() if value != ''}
    if supplied:
        require(supplied.keys() == names, 'Проверьте данные доступа.')
        values = supplied
    elif names:
        try:
            user_dir()
            saved = read_json(path)
        except FileNotFoundError:
            raise Refused('Введите данные доступа к серверу.') from None
        require(isinstance(saved, dict) and saved.keys() == names | binding.keys()
                and all(saved[key] == val for key, val in binding.items()),
                'Введите данные доступа для нового адреса.')
        values = {key: saved[key] for key in names}
    else:
        values = {}
    for value in values.values():
        require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9._~+/=-]{1,2048}', value),
                'Недопустимые данные доступа.')
    if supplied and persist:
        save(path, binding | values)
    return values


def read_entry(discovery=False):
    data = sys.stdin.buffer.read(MAX_BODY + 1)
    require(len(data) <= MAX_BODY)
    entry = parse(data)
    require(isinstance(entry, dict))
    if discovery:
        entry.pop('model', None)
    profile = {key: entry.pop(key) for key in PROFILE_KEYS if key in entry}
    validate(profile, discovery)
    return profile, entry


@contextlib.contextmanager
def configuration_lock():
    if sys.platform == 'win32':
        with winfiles.lock(USER):
            yield
        return
    fd = os.open(USER, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def configure():
    profile, entry = read_entry()
    key = profile['id']
    user_dir(create=True)
    with configuration_lock():
        managed, entries = profiles()
        require(not managed or entries.get(key) == profile, 'Профиль не разрешён администратором.')
        credentials(profile, entry, persist=True)
        if not managed:
            entries[key] = profile
            save(USER / 'connections.json', {'profiles': list(entries.values())})
        if profile['auth'] == 'local':
            (USER / (key + '.credentials.json')).unlink(missing_ok=True)
    return {'id': key}


def check_strings(obj, secrets, outgoing=False):
    if isinstance(obj, str):
        if any(len(value) >= SECRET_SCAN_MIN and value in obj for value in secrets):
            raise Blocked('Request blocked: the conversation contains the inference connection secret. '
                          'Start a new conversation without it.')
        if outgoing:
            for kind, pattern in PROTECTED:
                if pattern.search(obj):
                    raise Blocked(f'Request blocked: the conversation contains credential material ({kind}). '
                                  'It was not sent to the model. Start a new conversation without it.')
    elif isinstance(obj, dict):
        for key, value in obj.items():
            check_strings(key, secrets, outgoing)
            check_strings(value, secrets, outgoing)
    elif isinstance(obj, list):
        for value in obj:
            check_strings(value, secrets, outgoing)


def function(obj):
    require(isinstance(obj, dict) and obj.get('type') == 'function')
    spec = obj.get('function')
    require(isinstance(spec, dict) and isinstance(spec.get('name'), str)
            and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', spec['name']))
    return spec


def message(obj):
    # Reasoning text from earlier turns is not forwarded: the approved models do not use it.
    require(isinstance(obj, dict))
    obj.pop('reasoning_content', None)
    require(obj.keys() <= {'role', 'content', 'name', 'tool_call_id', 'tool_calls'})
    role = obj.get('role')
    require(role in ('system', 'developer', 'user', 'assistant', 'tool'))
    for key in ('name', 'tool_call_id'):
        if key in obj:
            require(isinstance(obj[key], str) and 0 < len(obj[key]) <= 256)
    require(('tool_call_id' in obj) == (role == 'tool'))
    if 'tool_calls' in obj:
        require(role == 'assistant' and isinstance(obj['tool_calls'], list) and obj['tool_calls'])
        for call in obj['tool_calls']:
            spec = function(call)
            require(call.keys() == {'id', 'type', 'function'} and isinstance(call['id'], str)
                    and spec.keys() == {'name', 'arguments'} and isinstance(spec['arguments'], str))
    content = obj.get('content')
    if isinstance(content, list):
        require(content and all(isinstance(part, dict) and part.keys() == {'type', 'text'}
                                and part['type'] == 'text' and isinstance(part['text'], str) for part in content))
    else:
        require(isinstance(content, str) or (content is None and 'tool_calls' in obj))


def chat(data, model):
    obj = parse(data)
    require(isinstance(obj, dict) and obj.keys() <= CHAT_FIELDS | CHAT_HINTS)
    require(obj.get('model') == model and obj.get('store', False) is False)
    for key in CHAT_HINTS:
        obj.pop(key, None)
    require(obj.get('n', 1) == 1 and type(obj.get('n', 1)) is int)
    if 'seed' in obj:
        require(type(obj['seed']) is int)
    require(isinstance(obj.get('messages'), list) and obj['messages'])
    for item in obj['messages']:
        message(item)
    for key in ('parallel_tool_calls', 'stream'):
        require(isinstance(obj.get(key, False), bool))
    stream = obj.get('stream', False)
    if 'stream_options' in obj:
        options = obj['stream_options']
        require(stream and isinstance(options, dict) and options.keys() == {'include_usage'}
                and isinstance(options['include_usage'], bool))
    if 'tools' in obj:
        require(isinstance(obj['tools'], list))
        for tool in obj['tools']:
            spec = function(tool)
            require(tool.keys() == {'type', 'function'} and spec.keys() <= {'name', 'description', 'parameters', 'strict'}
                    and isinstance(spec.get('parameters', {}), dict) and isinstance(spec.get('description', ''), str)
                    and isinstance(spec.get('strict', False), bool))
    choice = obj.get('tool_choice', 'auto')
    if choice not in ('auto', 'none', 'required'):
        require(function(choice).keys() == {'name'} and choice.keys() == {'type', 'function'})
    if 'stop' in obj:
        stops = obj['stop'] if isinstance(obj['stop'], list) else [obj['stop']]
        require(1 <= len(stops) <= 4 and all(isinstance(s, str) for s in stops))
    for key, low, high in (('temperature', 0, 2), ('top_p', 0, 1), ('presence_penalty', -2, 2),
                           ('frequency_penalty', -2, 2)):
        value = obj.get(key, 0)
        require(type(value) in (float, int) and low <= value <= high)
    require(not ('max_tokens' in obj and 'max_completion_tokens' in obj))
    for key in ('max_tokens', 'max_completion_tokens'):
        if key in obj:
            # The output limit itself is owned by the inference server.
            require(type(obj[key]) is int and obj[key] > 0)
    return obj, stream


@contextlib.contextmanager
def deadline(seconds, connection=None):
    # Socket timeouts alone do not bound DNS resolution or a slow trickle of bytes.
    if sys.platform == 'win32':
        expired = threading.Event()
        def cancel():
            expired.set()
            target = getattr(connection, '_deadline_socket', None) or getattr(connection, 'sock', None) or connection
            if target is not None:
                with contextlib.suppress(OSError, AttributeError):
                    target.shutdown(socket.SHUT_RDWR)
                with contextlib.suppress(OSError):
                    target.close()
        timer = threading.Timer(seconds, cancel)
        timer.daemon = True
        timer.start()
        try:
            yield
            if expired.is_set():
                raise TimeoutError
        finally:
            timer.cancel()
            timer.join()
        return
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


def timed_out(*_):
    raise TimeoutError


@functools.cache
def tls():
    context = ssl.create_default_context()
    paths = ssl.get_default_verify_paths()
    # Python from python.org on macOS ships OpenSSL without certificates until the user runs
    # "Install Certificates.command"; the system bundle then verifies the same public CAs.
    if sys.platform == 'darwin' and paths.cafile is None and paths.capath is None:
        context.load_verify_locations('/etc/ssl/cert.pem')
    return context


@contextlib.contextmanager
def upstream(profile, access, body=None, stream=False):
    timeout = PROBE_TIMEOUT if body is None else CHAT_TIMEOUT
    host, port = profile['host'], profile['port']
    headers = {'Connection': 'close', 'Accept': 'text/event-stream' if stream else 'application/json',
               'User-Agent': 'AgentProof-Broker/1'}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    if profile['auth'] == 'local':
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    else:
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=tls())
        if profile['auth'] == 'bearer':
            headers['Authorization'] = 'Bearer ' + access['token']
        else:
            headers['CF-Access-Client-Id'] = access['clientId']
            headers['CF-Access-Client-Secret'] = access['clientSecret']
    if sys.platform == 'win32':
        conn._create_connection = winipc.tcp_connection
    with deadline(timeout, conn), contextlib.closing(conn):
        conn.request('GET' if body is None else 'POST', MODELS if body is None else CHAT, body, headers)
        if sys.platform == 'win32':
            conn._deadline_socket = conn.sock
        with conn.getresponse() as response:
            require(response.status == 200 and response.headers.get_content_type() == headers['Accept'])
            require(response.getheader('Content-Encoding', 'identity') == 'identity')
            size = response.getheader('Content-Length')
            if size is not None:
                require(size.isdecimal() and int(size) <= MAX_RESPONSE and not response.chunked)
            yield response


def response_json(response, secrets):
    data = response.read(MAX_RESPONSE + 1)
    require(len(data) <= MAX_RESPONSE and not response.length)
    obj = parse(data)
    require(isinstance(obj, dict) and 'error' not in obj)
    check_strings(obj, secrets)
    return obj


def probe(profile, access):
    with upstream(profile, access) as response:
        entries = response_json(response, access.values()).get('data')
        require(isinstance(entries, list) and 0 < len(entries) <= 1024)
        names = []
        for entry in entries:
            require(isinstance(entry, dict) and isinstance(entry.get('id'), str) and MODEL.fullmatch(entry['id']))
            names.append(entry['id'])
        return {'models': names}


def events(response, secrets):
    remaining = MAX_RESPONSE
    while True:
        line = response.readline(min(remaining + 1, MAX_BODY + 1))
        remaining -= len(line)
        require(remaining >= 0 and len(line) <= MAX_BODY and line.endswith(b'\n'))
        line = line.rstrip(b'\r\n')
        if not line:
            continue
        if line.startswith(b':'):
            yield b': loading\n\n'
            continue
        require(line.startswith(b'data:'))
        payload = line[5:].strip()
        if payload == b'[DONE]':
            yield b'data: [DONE]\n\n'
            return
        chunk = parse(payload)
        require(isinstance(chunk, dict) and 'error' not in chunk and isinstance(chunk.get('choices'), list))
        check_strings(chunk, secrets)
        yield b'data: ' + encode(chunk) + b'\n\n'


def request(reader):
    start = reader.readline(1024)
    method, path, version = start.split(b' ')
    require(version in (b'HTTP/1.1\r\n', b'HTTP/1.0\r\n') and
            (method, path) in ((b'GET', MODELS.encode()), (b'POST', CHAT.encode())))
    headers = {}
    remaining = 16384
    while True:
        line = reader.readline(remaining + 1)
        remaining -= len(line)
        require(remaining >= 0 and line.endswith(b'\r\n'))
        if line == b'\r\n':
            break
        key, value = line[:-2].split(b':', 1)
        key = key.lower()
        require(re.fullmatch(rb'[a-z0-9-]+', key) and key not in headers and re.fullmatch(rb'[\t -~]*', value))
        headers[key] = value.strip().lower()
    require(not headers.keys() & {b'transfer-encoding', b'content-encoding', b'expect', b'upgrade'})
    size = headers.get(b'content-length', b'0')
    require(size.isdigit() and len(size) <= 8)
    if method == b'GET':
        require(int(size) == 0)
        return None
    require(0 < int(size) <= MAX_BODY and re.fullmatch(rb'application/json(?:;\s*charset=utf-8)?',
                                                      headers.get(b'content-type', b'')))
    data = reader.read(int(size))
    require(len(data) == int(size))
    return data


class ClientGone(Exception):
    pass


class Handler(socketserver.StreamRequestHandler):
    timeout = 10

    def send(self, data):
        try:
            self.wfile.write(data)
        except OSError:
            raise ClientGone from None

    def reply(self, obj, status=b'200 OK'):
        body = encode(obj)
        self.send(b'HTTP/1.1 ' + status + b'\r\nConnection: close\r\nContent-Type: application/json\r\n'
                  b'x-should-retry: false\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)

    def handle(self):
        with contextlib.suppress(ClientGone):
            self.process()

    def drain(self):
        # Closing a socket with unread input resets it and the client would lose the answer.
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(1)
            remaining = 2 * MAX_BODY
            while remaining > 0 and (chunk := self.connection.recv(65536)):
                remaining -= len(chunk)

    def begin(self):
        if not self.started:
            self.send(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n'
                      b'Cache-Control: no-store\r\n\r\n')
            self.started = True

    def refuse(self, message, kind, status=b'403 Forbidden'):
        error = {'error': {'message': message, 'type': kind}}
        if self.started:
            self.send(b'data: ' + encode(error) + b'\n\n')
        else:
            self.reply(error, status)

    def waiting(self):
        """Keep a program that expects a stream from giving up, and notice when it did."""
        if self.stream and time.monotonic() - self.heard > 2:
            self.heard = time.monotonic()
            self.begin()
            self.send(b': waiting\n\n')

    def process(self):
        server = self.server
        model = server.profile['model']
        secrets = server.access.values()
        self.started = self.stream = False
        self.heard = time.monotonic()
        try:
            with deadline(10, self.connection):
                data = request(self.rfile)
                if server.offline:
                    self.reply({'error': {'message': 'Inference offline'}}, b'403 Offline')
                    return
                if data is not None:
                    obj, stream = chat(data, model)
            if data is not None:
                self.stream = stream
                server.guard.prepare(obj, self.waiting)
                # Only now: an invisible character inside a key must not hide it.
                check_strings(obj, secrets, outgoing=True)
                server.guard.decide(obj, self.waiting)
                body = encode(obj)
                require(len(body) <= MAX_BODY)
        except Blocked as blocked:
            self.refuse(str(blocked), 'credential_blocked')
            return
        except (OSError, ValueError, RecursionError):
            self.refuse('Request blocked: unsupported request shape.', 'invalid_request')
            self.drain()
            return
        if data is None:
            self.reply({'object': 'list', 'data': [{'object': 'model', 'id': model}]})
            return
        try:
            with upstream(server.profile, server.access, body, stream) as response:
                if stream:
                    for event in events(response, secrets):
                        self.begin()
                        self.send(event)
                else:
                    obj = response_json(response, secrets)
                    require(isinstance(obj.get('choices'), list) and obj['choices'])
                    self.reply(obj)
        except (OSError, ValueError, RecursionError, http.client.HTTPException):
            server.offline = True
            server.marker.touch(mode=0o600)
            self.refuse('Inference offline', 'connection_error', b'403 Offline')


class Broker(winipc.PipeServer if sys.platform == 'win32' else socketserver.UnixStreamServer):
    # Serial by design: no second request can race a failed generation.
    def verify_request(self, client, address):
        if sys.platform == 'win32':
            return client.verify(self.owner, self.package)
        if sys.platform == 'darwin':
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            uid_value, gid_value = ctypes.c_uint(), ctypes.c_uint()
            if libc.getpeereid(client.fileno(), ctypes.byref(uid_value), ctypes.byref(gid_value)):
                return False
            uid = uid_value.value
        else:
            _, uid, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return uid == os.getuid()

    def handle_error(self, client, address):
        # Never print a traceback containing transport or profile details; keep serving.
        pass


def serve(profile, access, path):
    require(path.is_absolute())
    secure_dir(path.parent)
    marker = Path(str(path) + '.offline')
    guard = outgoing.Guard(path)
    if sys.platform == 'win32':
        if path.exists():
            path.unlink()
        with Broker(path, Handler) as server:
            marker.unlink(missing_ok=True)
            server.marker, server.offline, server.guard = marker, False, guard
            server.profile, server.access = profile, access
            print('{"ready":true}', flush=True)
            server.serve_forever()
        return
    if os.path.lexists(path):
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid())
        path.unlink()
    address = str(path)
    if sys.platform == 'darwin':
        os.chdir(path.parent)
        address = path.name
    with Broker(address, Handler) as server:
        path.chmod(0o600)
        marker.unlink(missing_ok=True)
        server.marker = marker
        server.offline = False
        server.guard = guard
        server.profile = profile
        server.access = access
        print('{"ready":true}', flush=True)
        server.serve_forever()


def main(args):
    if args == ['configure']:
        return configure()
    managed, entries = profiles()
    if args == ['probe']:
        profile, entry = read_entry(discovery=True)
        if managed:
            # Per-user credential entry for an administrator profile: every other field is locked.
            allowed = entries.get(profile['id'])
            require(allowed is not None and profile == {k: v for k, v in allowed.items() if k != 'model'},
                    'Профиль не разрешён администратором.')
        return probe(profile, credentials(profile, entry))
    if args == ['connections']:
        return {'managed': managed, 'profiles': list(entries.values())}
    require((len(args) == 2 and args[0] == 'probe') or (len(args) == 3 and args[0] == 'serve'))
    profile = entries.get(args[1])
    require(profile is not None, 'Профиль не разрешён или не найден.')
    access = credentials(profile)
    if args[0] == 'probe':
        return probe(profile, access)
    return serve(profile, access, Path(args[2]))


def run(args):
    os.umask(0o077)
    if sys.platform != 'win32':
        os.closerange(3, os.sysconf('SC_OPEN_MAX'))
        signal.signal(signal.SIGALRM, timed_out)
    os.environ.pop('SSLKEYLOGFILE', None)
    try:
        result = main(args)
    except (OSError, ValueError, RecursionError, http.client.HTTPException) as exc:
        error = str(exc) if isinstance(exc, Refused) else 'Проверьте адрес, порт, ключи и доступность сервера.'
        print(json.dumps({'error': error}))
        return 1
    if result is not None:
        print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
