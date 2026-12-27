"""Which analysis model this computer asks (judge.py), and the keys it is reached with.

analyzer.json is {"url": ..., "connection": <profile id>}: the administrator's file before the employee's own in the
state directory. The keys are copied from that connection when the setting is saved, bound to the address of the
model, and sent only there and only over HTTPS. The desktop never receives them.

For the desktop: analyzer.py STATE show | save URL CONNECTION | check [URL CONNECTION] | clear
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import locations

SETTINGS = 'analyzer.json'
# The keys are those of a connection with this id to broker.credentials: analyzer.credentials.json.
PROFILE = 'analyzer'
AGENT = 'AgentProof-Analyzer/1'  # Cloudflare refuses the default User-Agent of urllib (error 1010)
WAIT = 10  # seconds for one answer
_LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
MANAGED = 'Модель анализа настроена администратором. Изменить настройку нельзя.'
ADDRESS = 'Укажите адрес вида https://scanner.example.com, без пути.'
PLAIN = 'Без HTTPS можно указать только IP-адрес этого компьютера или локальной сети.'
PLAIN_KEYS = 'Ключи передаются только по HTTPS. Выберите «Без ключа» или адрес https://.'


def setting(state):
    """(managed, the setting or None without one). A file that is there but unreadable is an empty setting."""
    for managed, base in ((True, locations.SYSTEM), (False, state)):
        try:
            doc = json.loads((base / SETTINGS).read_bytes())
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return managed, {}
        return managed, doc if isinstance(doc, dict) else {}
    return False, None


def address(state):
    """The URL of the model, '' when the setting is there but broken, None without one."""
    doc = setting(state)[1]
    if doc is None:
        return None
    try:
        return str(doc['url']).rstrip('/')
    except KeyError:
        return ''  # meant to be there: say that nothing answers


def asker(url, access=None):
    """ask(path, body=None): the answer of the model at URL. Over HTTPS it carries ACCESS, the keys of a connection,
    or else the keys saved for this very address; over plain HTTP no key at all."""
    import urllib.request
    import broker
    if not url.startswith(('http://', 'https://')):
        raise ValueError('url')

    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_):
            return None  # the keys would go along to the new address

    handlers = [urllib.request.ProxyHandler({}), Stay()]  # the server is on the company's network or behind Access
    headers = {'Content-Type': 'application/json', 'User-Agent': AGENT}
    if url.startswith('https://'):
        handlers.append(urllib.request.HTTPSHandler(context=broker.tls()))
        access = saved(url) if access is None else access
        if 'token' in access:
            headers['Authorization'] = 'Bearer ' + access['token']
        elif access:
            headers['CF-Access-Client-Id'] = access['clientId']
            headers['CF-Access-Client-Secret'] = access['clientSecret']
    opener = urllib.request.build_opener(*handlers)

    def ask(path, body=None):
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode()
        with opener.open(urllib.request.Request(url + path, data, headers), timeout=WAIT) as response:
            answer = json.loads(response.read(1024 * 1024))
        if not isinstance(answer['model'], str):
            raise ValueError('model')
        return answer
    return ask


def saved(url):
    """The keys saved for the server at URL; none when they were saved for another address."""
    import broker
    try:
        broker.user_dir()
        auth = broker.read_json(broker.USER / (PROFILE + '.credentials.json'))['auth']
        return broker.credentials(_server(url, auth))
    except (OSError, ValueError, LookupError, TypeError):
        return {}


def _server(url, auth):
    parts = urlsplit(url)
    return {'id': PROFILE, 'host': parts.hostname, 'port': parts.port or 443, 'auth': auth}


def _checked(url):
    """URL without a trailing slash, if the employee may choose it: HTTPS, or HTTP to an address of this computer
    or of the local network, which needs no name lookup to know."""
    import broker
    url = url.rstrip('/')
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise broker.Refused(ADDRESS) from None
    broker.require(parts.scheme in ('http', 'https') and host and '@' not in parts.netloc
                   and url == parts.scheme + '://' + parts.netloc, ADDRESS)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        broker.require(len(host) <= 253 and not labels[-1].isdigit() and all(map(_LABEL.fullmatch, labels)), ADDRESS)
        ip = None
    else:
        broker.require(not ip.is_unspecified and not ip.is_multicast, ADDRESS)
    broker.require(parts.scheme == 'https' or (ip is not None and (ip.is_private or ip.is_loopback)), PLAIN)
    return url


def _connection(url, key):
    """(auth, keys) of the saved connection KEY for the model at URL, or None for no key."""
    import broker
    if not key:
        return None
    profile = broker.profiles()[1].get(key)
    broker.require(profile is not None, 'Подключение не найдено. Выберите другое.')
    broker.require(profile['auth'] != 'local', 'У этого подключения нет ключей. Выберите «Без ключа».')
    broker.require(url.startswith('https://'), PLAIN_KEYS)
    try:
        return profile['auth'], broker.credentials(profile)
    except broker.Refused:
        raise broker.Refused(f'Сначала сохраните ключи подключения «{profile["name"]}».') from None


def show(state):
    managed, doc = setting(state)
    doc = doc or {}
    return {'url': str(doc.get('url', '')).rstrip('/'), 'connection': str(doc.get('connection', '')),
            'managed': managed}


def save(state, url, key):
    """Choose the model and the connection whose keys it gets. The administrator's choice cannot change, but the
    employee still copies the keys of the connection it names."""
    import broker
    url = _checked(url)
    broker.user_dir(create=True)
    with broker.configuration_lock():
        managed, doc = setting(state)
        if managed:
            broker.require(str(doc.get('url', '')).rstrip('/') == url and doc.get('connection', '') == key, MANAGED)
        found = _connection(url, key)
        if found:
            broker.credentials(_server(url, found[0]), found[1], persist=True)
        else:
            (broker.USER / (PROFILE + '.credentials.json')).unlink(missing_ok=True)
        if not managed:
            _write(state / SETTINGS, {'url': url} | ({'connection': key} if key else {}))
    return show(state)


def clear(state):
    import broker
    broker.user_dir(create=True)
    with broker.configuration_lock():
        broker.require(not setting(state)[0], MANAGED)
        (state / SETTINGS).unlink(missing_ok=True)
        (broker.USER / (PROFILE + '.credentials.json')).unlink(missing_ok=True)
    return show(state)


def check(state, url=None, key=None):
    """The version of the model, asked the way judge.py asks it: the saved setting, or the form before saving."""
    import broker
    if url is None:
        url = address(state)
        broker.require(url is not None, 'Адрес модели анализа не задан.')
        ask = asker(url)
    else:
        url = _checked(url)
        found = _connection(url, key)
        ask = asker(url, found[1] if found else {})
    result = {}

    def health():
        try:
            result['model'] = ask('/health')['model']
        except Exception as error:  # handed to the main thread, which explains it
            result['error'] = error
    # In a thread: a timeout of a socket covers neither the name lookup nor an answer that trickles in.
    thread = threading.Thread(target=health, daemon=True)
    thread.start()
    thread.join(WAIT)
    broker.require(not thread.is_alive(), f'Сервер не ответил за {WAIT} секунд.')
    if 'error' in result:
        raise _problem(result['error'])
    return {'model': result['model']}


def _problem(error):
    """What went wrong, in words the employee can act on."""
    import http.client
    import ssl
    import urllib.error
    import broker
    if isinstance(error, urllib.error.HTTPError):
        if error.code in (401, 403):
            return broker.Refused('Сервер отказал в доступе. Проверьте ключи подключения и правила Cloudflare Access.')
        if 300 <= error.code < 400:
            return broker.Refused('Сервер перенаправляет запрос, например на вход Cloudflare Access. '
                                  'Проверьте ключи подключения.')
        if error.code in (502, 503, 504, 530):
            return broker.Refused('Сервер модели анализа не запущен или туннель до него не работает.')
        return broker.Refused(f'Сервер ответил ошибкой {error.code}.')
    if isinstance(error, urllib.error.URLError) and isinstance(error.reason, ssl.SSLCertVerificationError):
        return broker.Refused('Сертификат сервера не прошёл проверку.')
    if isinstance(error, (OSError, http.client.HTTPException)):
        return broker.Refused('Не удалось связаться с сервером. Проверьте адрес и сеть.')
    if isinstance(error, (ValueError, LookupError, TypeError)):
        return broker.Refused('По этому адресу отвечает не модель анализа.')
    return error


def _write(path, doc):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as file:
            json.dump(doc, file, ensure_ascii=False)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def main(args):
    import broker
    broker.require(len(args) >= 2 and Path(args[0]).is_absolute())
    state, command = Path(args[0]), args[1:]
    if command == ['show']:
        return show(state)
    if command == ['clear']:
        return clear(state)
    if command == ['check']:
        return check(state)
    broker.require(len(command) == 3 and command[0] in ('save', 'check'))
    return (save if command[0] == 'save' else check)(state, command[1], command[2])


def run(args):
    import http.client
    import broker
    os.umask(0o077)
    os.environ.pop('SSLKEYLOGFILE', None)
    try:
        result = main(args)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        error = str(exc) if isinstance(exc, broker.Refused) else 'Не удалось сохранить настройку модели анализа. ' \
                                                                 'Проверьте права папок AgentProof.'
        print(json.dumps({'error': error}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
