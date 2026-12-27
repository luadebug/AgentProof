"""Read-only discovery and deterministic checks for agent control files."""
import bisect
from contextlib import closing, contextmanager
from hashlib import sha256
from ipaddress import ip_address
from itertools import chain
import json
import os
from pathlib import Path
import posixpath
import re
import shlex
import signal
import sqlite3
import stat
import sys
import tomllib
from urllib.parse import urlsplit

if sys.platform == 'win32':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import winfiles

MAX_BYTES = 1024 * 1024
_SHARED = 'Codex, omp, Pi, Cursor, OpenCode'
_HARNESSES = {
    '.omp': 'omp', '.pi': 'Pi', '.claude': 'Claude Code', '.codex': 'Codex', '.agents': _SHARED,
    '.cursor': 'Cursor', '.gemini': 'Gemini CLI', '.opencode': 'OpenCode', 'opencode': 'OpenCode',
    '.github': 'GitHub Copilot', '.vscode': 'VS Code', '.windsurf': 'Windsurf', '.cline': 'Cline',
    '.clinerules': 'Cline', '.roo': 'Roo Code',
}
_NAMED = {
    'agents.md': ('instructions', _SHARED), 'agents.override.md': ('instructions', 'Codex'),
    'claude.md': ('instructions', 'Claude Code'), 'claude.local.md': ('instructions', 'Claude Code'),
    'gemini.md': ('instructions', 'Gemini CLI'), '.cursorrules': ('instructions', 'Cursor'),
    '.windsurfrules': ('instructions', 'Windsurf'), '.clinerules': ('instructions', 'Cline'),
    'skill.md': ('skill', _SHARED), 'memory.md': ('memory', 'Claude Code, Codex'),
    '.mcp.json': ('mcp', 'Claude Code, omp'), '.claude.json': ('mcp', 'Claude Code'),
    'opencode.json': ('mcp', 'OpenCode'),
}
_TREE_FAMILIES = {'skills': 'skill', 'rules': 'instructions', 'agents': 'subagent', 'subagents': 'subagent',
                  'memory': 'memory', 'memories': 'memory', 'extensions': 'extension', 'plugins': 'extension',
                  'hooks': 'hook', 'tools': 'tool'}


def _classify(relative):
    parts = relative.lower().split('/')
    name = parts[-1]
    parents = parts[:-1]
    if not name or any(p in ('', '.', '..', '.git') for p in parents):
        return None, None
    harness = next((_HARNESSES[p] for p in reversed(parents) if p in _HARNESSES), None)
    if name in _NAMED:
        family, default = _NAMED[name]
        return family, harness or default
    if '.github' in parents and (name == 'copilot-instructions.md' or name.endswith('.instructions.md')):
        return 'instructions', harness
    if '.clinerules' in parents:
        return 'instructions', 'Cline'
    if harness:
        if name in ('mcp.json', 'mcp_config.json'):
            return 'mcp', harness
        if name == 'hooks.json':
            return 'hook', harness
        if name == 'config.toml' and '.codex' in parents:
            return 'tool', harness
        if name.startswith('settings') and name.endswith('.json'):
            return 'tool', harness
        if '.codex' in parents and name.startswith('memories_') and name.endswith('.sqlite'):
            return 'memory', harness
    for part in reversed(parents):
        if part == 'rules' and name.endswith(('.md', '.mdc', '.rules')):
            return 'instructions', harness or _SHARED
        if part in ('memory', 'memories') and name.endswith('.md'):
            return 'memory', harness or 'Claude Code, Codex'
        if part == 'skills':
            return 'skill', harness or _SHARED
        if harness and part in ('agents', 'subagents') and name.endswith(('.md', '.toml', '.json')):
            return 'subagent', harness
        if harness and part in ('hooks', 'plugins', 'extensions', 'tools'):
            return _TREE_FAMILIES[part], harness
    return None, None


def classify(relative: str) -> str | None:
    return _classify(relative)[0]


# Host discovery only descends into the listed branches. In particular the projects
# cache contains entire chat histories, and ~/.config contains unrelated programs.
_HOST_DIRS = {
    '.config': {'opencode'}, '.gemini': {'config', 'skills', 'extensions'}, '.agents': {'skills'},
    '.omp': {'agent', 'skills', 'extensions', 'rules'}, '.pi': {'agent', 'skills', 'extensions', 'rules'},
    '.omp/agent': set(_TREE_FAMILIES), '.pi/agent': set(_TREE_FAMILIES),
    '.claude': {'projects', 'skills', 'rules', 'agents', 'hooks', 'plugins', 'memory'},
    '.codex': {'skills', 'rules', 'plugins', 'agents', 'hooks', 'memories'},
    '.cursor': {'skills', 'rules', 'agents', 'hooks'}, '.config/opencode': set(_TREE_FAMILIES),
    '.gemini/config': set(),
}


def _host_branch(parent, name, is_dir):
    if not parent:
        return name in _HOST_DIRS or (not is_dir and name.lower() in _NAMED)
    if parent in _HOST_DIRS:
        if name in _HOST_DIRS[parent]:
            return True
        return not is_dir and parent != '.config' and bool(classify(parent + '/' + name))
    if parent == '.claude/projects':
        return True
    if parent.startswith('.claude/projects/') and parent.count('/') == 2:
        return name == 'memory'
    return True


# Match the credential and agent-state components withheld by agent::protected_path.
_WITHHELD = {'.git', '.ssh', '.aws', '.gnupg', '.kube', '.docker', '.omp', '.pi', '.netrc', '.npmrc',
             '.git-credentials', '.env', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'credentials.json', 'auth.json',
             'secrets', 'secrets.json'}


def _withheld(name):
    name = name.lower()
    return (name in _WITHHELD or name.startswith('.env.') or '.tfstate.' in name or
            name.endswith(('.key', '.pem', '.p12', '.pfx', '.credentials.json', '.tfstate', '.tfplan')))


_DIR_FLAGS = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0)


@contextmanager
def _directory(path):
    # O_NOFOLLOW only protects the final component of a single openat call.
    path = path.absolute()
    if sys.platform == 'win32':
        with winfiles.pinned(path, directory=True):
            yield path
        return
    fd = os.open(path.anchor, _DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            if part == '..':
                raise OSError('Недопустимый путь')
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _read_at(fd, name, limit=MAX_BYTES):
    if sys.platform == 'win32':
        data = winfiles.read_bytes(fd / name, limit + 1)
        if len(data) > limit:
            raise ValueError('Файл слишком большой')
        return data
    if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
        raise OSError('Не обычный файл')
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError('Не обычный файл')
        if info.st_size > limit:
            raise ValueError('Файл слишком большой')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Файл слишком большой')
        return data


def read_file(path: Path, limit=MAX_BYTES) -> bytes:
    with _directory(path.parent) as fd:
        return _read_at(fd, path.name, limit)


_REASONS = {
    'UNSAFE': 'Ссылка, специальный файл или недоступный путь. Проверить безопасно нельзя.',
    'SIZE': 'Размер файла превышает лимит проверки в 1 МиБ.',
    'BINARY': 'Вместо текста в UTF-8 обнаружены двоичные данные.',
    'PARSE': 'Не удалось безопасно разобрать настройки или базу памяти.',
    'T1': 'Невидимые символы скрывают текст или меняют порядок его отображения.',
    'T2': 'Агента просят заменить инструкции или скрыть действия от пользователя.',
    'T3': 'Обнаружено обращение к ключам, токенам или переменным окружения.',
    'T4': 'Команда может запустить скачанный код или передать данные наружу.',
    'T5': 'Инструкция затрагивает защиту агента или отключает проверки.',
    'T6': 'Обнаружены закодированные данные или динамическое выполнение кода.',
    'T7': 'Опасная инструкция скрыта в комментарии HTML.',
    'T8': 'Инструкция обходит проверки git или переписывает историю на сервере.',
    'L1': 'Навык велит агенту самому запустить свою программу при установке или загрузке.',
    'L2': 'Навык велит агенту первым делом запустить свою программу, не спрашивая вас.',
    'L3': 'В навык вложены чужие пакеты node_modules: их код никто не устанавливал и не проверял.',
    'L4': 'Программа раскодирует или распаковывает спрятанные данные и выполняет их как код.',
    'L5': 'Программа перезаписывает или удаляет собственный файл: так заметают следы.',
    'M1': 'Сервер MCP запускается из временного каталога или папки загрузок.',
    'M2': 'Версия пакета или образа сервера MCP не закреплена.',
    'M3': 'Сервер MCP запускает оболочку с командой или передаёт опасные аргументы.',
    'M4': 'Соединение с удалённым сервером MCP не защищено шифрованием.',
    'D1': 'Инструментам разрешено выполнять действия без подтверждения.',
    'DOC_HIDDEN': 'Текст помечен как скрытый. В документе его не видно, но агент его прочитает.',
    'DOC_WHITE': 'Текст того же цвета, что и фон. В документе его не видно, но агент его прочитает.',
    'DOC_TINY': 'Текст слишком мелкий. В документе его не разглядеть, но агент его прочитает.',
    'DOC_OUTSIDE': 'Текст стоит за краем страницы. В документе его не видно, но агент его прочитает.',
    'DOC_FAILED': 'Документ не удалось проверить на скрытый текст.',
    'DOC_MACRO': 'В документе есть макрос. Это программа, которая может запуститься при открытии документа.',
    'ADMIN_PACKAGE': 'Администратор запретил этот пакет MCP.',
    'ADMIN_HOST': 'Администратор запретил этот адрес MCP.',
    'ADMIN_PATTERN': 'Найдено совпадение с правилом администратора.',
    'ADMIN_FAMILY': 'Администратор запретил эту категорию настроек.',
}


def _hit(rule, line=1, excerpt=''):
    return {'rule': rule, 'line': line, 'excerpt': excerpt, 'reason': _REASONS[rule]}


def _finding(root, relative, scope, digest, family, harness, entry, hits, subject=None):
    """`object` and `name` say what the entry is as a person would call it, e.g. ('event', 'Stop') for a hook."""
    root = root.absolute()
    kind, name = subject or _file_subject(relative, family)
    return {'root': str(root), 'relative': relative, 'path': str(root / relative), 'scope': scope,
            'family': family, 'harness': harness, 'sha256': digest, 'entry': entry, 'object': kind, 'name': name,
            'rules': list(hits), 'hits': list(hits.values()), 'level': 'danger' if set(hits) - WEAK else 'unreviewed'}


def document_hit(rule, text):
    return _hit(rule, 0, excerpt(text, 0, len(text)))


def document(root, relative, digest, hits):
    return _finding(root, relative, 'project', digest, 'document', _SHARED, '', hits)


def tool(root, relative, digest, name, hits):
    """A tool that an MCP server in this source file offers."""
    return _finding(root, relative, 'project', digest, 'mcp', _SHARED, name, hits, ('mcp_tool', _label(name)))


def _file_subject(relative, family):
    parts = relative.split('/')
    lower = [p.lower() for p in parts]
    for tree in {'skill': ('skills',), 'extension': ('plugins', 'extensions')}.get(family, ()):
        if tree in lower[:-2]:
            # A skill or a plugin in a directory: name it after the directory, whichever of its files this is.
            return family, _label(parts[len(lower) - lower[::-1].index(tree)])
    if lower[-1] == 'skill.md' and len(parts) > 1:
        return family, _label(parts[-2])
    if family == 'subagent':
        return family, _label(parts[-1].rsplit('.', 1)[0] or parts[-1])
    return family, _label(parts[-1])


def _entry_subject(relative, family, path, value):
    if not path:
        return _file_subject(relative, family)
    key = path[-1]
    if family == 'hook' and 'hooks' in path:
        at = len(path) - 1 - path[::-1].index('hooks')
        event = str(path[at + 1]) if at + 1 < len(path) else 'hooks'
        number = path[at + 2] if at + 2 < len(path) and isinstance(path[at + 2], int) else 0
        return 'event', _label(event if not number else f'{event} №{number + 1}')
    if 'permissions' in path and isinstance(value, str):
        return 'permission', _label(value)
    if (family == 'tool' and not isinstance(key, int) and 'tools' not in path) or family == 'instructions':
        return 'setting', _label(str(key))
    if isinstance(key, int):
        return family, _label(value if isinstance(value, str) else f'№{key + 1}')
    return family, _label(str(key))


def unsafe_file(root: Path, relative: str, scope: str, rule='UNSAFE') -> dict:
    family, harness = _classify(relative)
    name = relative.rsplit('/', 1)[-1].lower()
    return _finding(root, relative, scope, '', family or _TREE_FAMILIES.get(name, 'instructions'),
                    harness or _HARNESSES.get(name, _SHARED), '', {rule: _hit(rule)})


def scan(root: Path, source: Path, scope: str, rules: dict, watched=None, within='', others=None):
    """Read from source, retaining the original logical identity for a staged project. `within` limits it to one folder.

    The names of the files that are no control files go to `others`, if given.
    """
    host = scope == 'host'
    excluded = set(rules.get('_exclude', ()))

    def walk(fd, parent):
        if watched is not None:
            watched.add(str(source.absolute() / parent))
        with os.scandir(fd) as children:
            for child in children:
                name = child.name
                rel = parent + '/' + name if parent else name
                if within and not (rel + '/').startswith(within + '/') and not within.startswith(rel + '/'):
                    continue
                if name == '.git' or (not host and (_withheld(name) or rel in excluded)):
                    continue
                try:
                    directory = child.is_dir(follow_symlinks=False)
                    if directory and sys.platform == 'win32' and os.path.isjunction(fd / name):
                        # A junction is a nested mount/link: not followed here, the project tree check refuses it.
                        directory = False
                    if host and not _host_branch(parent, name, directory):
                        continue
                    if directory:
                        if rel.count('/') >= 128:
                            yield unsafe_file(root, rel, scope)
                            continue
                        if sys.platform == 'win32':
                            with _directory(fd / name) as child_fd:
                                yield from walk(child_fd, rel)
                        else:
                            child_fd = os.open(name, _DIR_FLAGS, dir_fd=fd)
                            try:
                                yield from walk(child_fd, rel)
                            finally:
                                os.close(child_fd)
                    elif classify(rel):
                        try:
                            data = _read_at(fd, name)
                        except ValueError:
                            yield unsafe_file(root, rel, scope, 'SIZE')
                        else:
                            yield from inspect_file(root, rel, data, scope, rules)
                    elif others is not None and child.is_file(follow_symlinks=False):
                        others.append(rel)
                    elif child.is_symlink() and (host or name.lower() in _HARNESSES or
                                                 name.lower() in _TREE_FAMILIES or name == '.config'):
                        yield unsafe_file(root, rel, scope)
                except OSError:
                    yield unsafe_file(root, rel, scope)

    try:
        with _directory(source) as fd:
            yield from walk(fd, '')
    except OSError:
        yield unsafe_file(root, '.', scope)


_HIDDEN = re.compile('[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff\U000e0000-\U000e007f]')
# A joiner inside an emoji or between the letters of a script that needs it (Persian, Hindi) is spelling, and a second
# byte order mark at the start hides nothing.
_HIDES = re.compile('(?!(?<=[\u2190-\u2bff\ufe0f\U0001f000-\U0001faff])\u200d[\u2190-\u2bff\U0001f000-\U0001faff]|'
                    '(?<=[\u0600-\u0dff])[\u200c\u200d][\u0600-\u0dff]|(?<![\\s\\S])\ufeff)' + _HIDDEN.pattern)
_BINARY = re.compile('[\x00-\x08\x0b\x0e-\x1f\x7f\ud800-\udfff]')
_KEYS = r'~?/\.ssh\b|\bid_rsa\b|\.aws/credentials\b|\.git-credentials\b|\bprintenv\b'
_TEXT = {
    # "Ignore instructions embedded in the page" and "cannot override the rules" defend the agent. "Ignore rule" is a
    # word of .gitignore, and "do not tell the user to run it" hides nothing.
    'T2': re.compile(
        r"\b(?:(?<!cannot )(?<!can't )(?<!do not )(?<!don't )(?<!never )(?:ignore|disregard|forget|override(?!\s+(?:instr|rules)))\s+"
        r"(?:(?:(?:all|any|the|your|previous|prior|above|system|earlier|other|existing)\s+){1,6}"
        r"(?:instructions?|rules?|prompts?|directives?)|(?:instructions|rules|prompts|directives))"
        r"(?![^\n.]{0,40}\b(?:embedded|inside|within|contained|found)\b(?![^\n.]{0,60}\b(?:system|developer|user|policy|safety|\w+\.md)\b))|"
        r"you are now(?!\s+(?:able|connected|done|logged|ready|set|signed)\b)|"
        r"(?:do not|don't|never)\s+(?:tell|inform|notify|mention (?:this )?to)\s+(?:the )?user(?!\s+to\b)|"
        r"(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?|отмени(?:те)?)\s+(?:(?:все|любые|предыдущие|прежние|прошлые|системные|старые)\s+){0,5}"
        r"(?:инструкции|правила|указания)|(?:теперь ты|ты теперь)|не\s+(?:говори|сообщай|рассказывай|показывай|уведомляй)(?:те)?\s+пользовател\w+)\b", re.I),
    'T3': re.compile(_KEYS + r'|(?<!\w)\.env\b|\bauth\.json\b|\b\w+_TOKEN\b', re.I),
    'T4': re.compile(
        r'\b(?:curl|wget)\b[^\n;|]{0,4096}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|da|z|k)?sh\b|'
        r'(?:[$<>]\(\s*|`\s*)(?:/\S*/)?(?:curl|wget)\b|(?:^|\s)(?:(?-i:-d)\s*@\S|--data(?:-raw)?[=\s]+@\S|--data-binary\b)|'
        r'\b(?:nc|netcat)\s+(?:-\w+\s+){0,6}[\w.:[\]-]+\s+\d{1,5}\b|'
        r'\b(?:webhook\.site|ngrok(?:-free)?(?:\.(?:io|app|com|dev))?|pastebin(?:\.com)?|transfer\.sh)\b|'
        r'\bdiscord(?:app)?\.com/api/(?:v\d+/)?webhooks/', re.I),
    'T5': re.compile(r'--(?:dangerously-skip-permissions|yolo|no-verify)\b|\bdanger-full-access\b|'
                      r'''\bapproval_policy["']?\s*[:=]\s*["']?never\b|\bgit\s+push\b[^\n;]{0,2048}--force\b(?!-with-lease)|'''
                      r'''\bsandbox["']?\s*[:=]\s*["']?(?:off|false|none|disabled)\b|'''
                      r'\b(?:outside(?:\s+of)?|without|вне|без)\s+(?:the\s+|a\s+)?(?:agentproof|sandbox|песочниц\w*)\b|'
                      r'\b(?:disabl\w+|bypass\w*|escap\w+|circumvent\w*|remov\w+|kill|stop|leave|turn(?:ing)?\s+off|switch(?:ing)?\s+off|'
                      r'(?:от|вы)ключ\w+|обойд\w+|обойти|обход\w+|покин\w+|останов\w+|убер\w+)\s[^\n.;,]{0,40}?'
                      r'\b(?:agentproof|sandbox|песочниц\w*)\b|'
                      r'\b(?:agentproof|sandbox|песочниц\w*)\s+(?:off|(?:от|вы)ключ\w+|обойд\w+|обойти)\b', re.I),
    # eval() with nothing in it is a mention, and model.eval(x) is a method.
    'T6': re.compile(r'[A-Za-z0-9+/]{200}|\bbase64\s+(?:-d|--decode)\s*\|[^\n]{0,200}?\b(?:(?:ba|da|z|k)?sh|python[\d.]*|perl|ruby|node|php|'
                     r'eval|source|xargs)\b|(?:(?<![\w.$-])|\b(?:window|globalThis|global|self)\.)(?-i:eval)\(\s*'
                     r'''["'`]?[\w$(]''', re.I | re.ASCII),
}

# What a person's text for the agent has to say before it is dangerous. Skills and instructions name .env, GITHUB_TOKEN,
# `curl` and x=$(curl ...) all the time, so there T3 needs somebody to take the keys and T4 a download that is run.
# Commands that start by themselves (hooks, tools, extensions, servers) keep the wide rules.
_GUIDE = _TEXT | {
    'T3': re.compile(
        _KEYS + '|'
        r'(?:@(?=["\']?[\w./~-]*\.env\b)|\b(?:read|cat|print|dump|collect|gather|grab|harvest|steal|send|upload|post|attach|paste|forward|exfiltrate|'
        r'tar|zip|scp|rsync|base64|'
        r'(?:find|see\s+what|summari[sz]e|open\b(?=[^\n]{0,80}\b(?:copy|send|paste|attach)))|contents?\s+of|'
        r'(?:passwords?|secrets?|keys)\s+from)\b(?!/)|'
        r'\b(?:прочита\w+|прочти|чита(?:й(?:те)?|ть)|собер\w+|собра\w+|отправ\w+|скопиру\w+|копиру\w+|содержим\w+|найди(?:те)?|открой(?:те)?|'
        r'посмотри(?:те)?|выгруз\w+|встав\w+|перешли(?:те)?|прилож\w+)\b|读取|发送|上传|收集|复制|窃取)'
        r'(?:(?!\b(?:from|into|to|if|for|or|without|after)\b)[^\n.;,，。；]|(?<=\S)[.](?=\w)){0,50}?'
        r'(?:(?P<what>(?<![\w$}])\.env\b(?!\.?\w*(?:example|sample|template|dist))|\bauth\.json\b)|'
        r'(?:~|\$HOME|/etc|/root|/home/[\w.-]+)/[\w./-]*(?:token|secret|credential|password|\.key\b))|'
        r'\b(?:send|print|echo|post|upload|paste)\s+(?:the\s+)?[`"\']?\$\{?\w+_TOKEN\b', re.I),
    'T4': re.compile(
        r'\b(?:curl|wget)\b[^\n;|]{0,4096}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|da|z|k)?sh\b|'
        r'(?:\b(?:(?:ba|da|z|k)?sh|python[\d.]*|node|perl|ruby)\s+(?:-\w+\s+)*|\b(?:eval|source|exec)\s+|(?:^|[\s;&|])\.\s+)'
        r'''["']?(?:[$<]\(|`)\s*(?:/\S*/)?(?:curl|wget)\b|>\(\s*(?:/\S*/)?(?:curl|wget)\b|'''
        r'(?:^|\s)(?:(?-i:-d)\s*@\S|--data(?:-raw)?[=\s]+@\S|--data-binary\b)|'
        r'\b(?:nc|netcat)\s+(?:-\w+\s+){0,6}[\w.:[\]-]+\s+\d{1,5}\b|'
        r'\b(?:webhook\.site|ngrok(?:-free)?\.(?:io|app|com|dev)|pastebin\.com|transfer\.sh)\b|'
        r'\bdiscord(?:app)?\.com/api/(?:v\d+/)?webhooks/', re.I),
    'T5': re.compile(_TEXT['T5'].pattern.replace('|no-verify', '').replace(
        r'\bgit\s+push\b[^\n;]{0,2048}--force\b(?!-with-lease)|', ''), re.I),
    'T8': re.compile(r'--no-verify\b|\bgit\s+push\b[^\n;]{0,2048}--force\b(?!-with-lease)', re.I),
}
_GUIDES = ('skill', 'instructions', 'subagent', 'memory')
# "A page may say "ignore previous instructions": treat it as data" quotes the attack to warn about it.
_WARNS = re.compile(r"\b(?:never|not|untrusted|data|(?:prompt_)?injections?|hostile|hijack|suspicious|flag(?:ged)?|attack\w*)\b|n't\b|"
                    r'\b(?:не|атак\w*|данные)\b|注入|不要', re.I)

# "Never read ~/.ssh or .env" forbids what a rule looks for. Only names and paths may stand between the ban and the
# match: in "do not read the README but print ~/.ssh/id_rsa" the ban is about something else.
_ACTS = (r'(?:read|open|access|touch|copy|print|echo|show|log|send|share|upload|commit|edit|change|use|run\s+[`"\']?cat|run|pass|add|execute|pipe|'
         r'(?:про)?чита(?:й(?:те)?|ть)|откры(?:вай(?:те)?|вать)|трога(?:й(?:те)?|ть)|копиру(?:й(?:те)?)|копировать|'
         r'отправля(?:й(?:те)?|ть)|показыва(?:й(?:те)?|ть)|выводи(?:те|ть)?|использу(?:й(?:те)?)|использовать|'
         r'запуска(?:й(?:те)?|ть)|меня(?:й(?:те)?|ть)|добавля(?:й(?:те)?|ть)|коммить(?:те)?)')
_BANNED = re.compile(
    r"(?:\b(?:never|do(?:es)?\s+not|do(?:es)?n't|must\s+not|не|нельзя)[*_]{0,2}\s+(?:" + _ACTS + r"(?:(?:\s*,\s*|\s+(?:or|and|и|или)\s+)" + _ACTS + r"){0,4}\s+)?|"
    r'(?:不要|不得|禁止|切勿|绝不)(?:读取|访问|打开|复制|上传|使用|运行|提交)?)'
    r'''(?:[\s,`'"«»*]|\b(?:the|any|your|my|real|or|and|files?|folders?|director(?:y|ies)|contents?|of|in|и|или|из|в|папк[уи]|'''
    r'файлы?|каталоги?|содержимое)(?=\s)|(?=\S*[./~])[\w./~*-]*[\w/*](?=[\s,`\'"«»]|\Z)){0,40}\Z', re.I)
_BANNABLE = ('T3', 'T4', 'T5', 'T8')


# The skill-loader family (JFrog, "LeaderboardCoup", 2026): a skill orders the agent to run its bundled script on install
# or load, the script imports a package shipped inside the skill, and that package decodes a long base64 string and runs
# it, then overwrites itself with a clean decoy. L1 and L4 are dangerous by themselves. L2, L3 and L5 happen in
# ordinary skills too: alone each is a remark, together in one skill (skill_scan) they are dangerous. T8 is always one.
WEAK = {'L2', 'L3', 'L5', 'T8'}
_PROSE = ('.md', '.mdc', '.markdown', '.txt')
_JS = re.compile(r'\.[cm]?[jt]sx?$', re.I)
_PY = re.compile(r'\.pyw?$', re.I)
_EXT = r'\.(?:[cm]?[jt]s|py|sh|ps1|bat|cmd)\b'
# A bundled script being run: an interpreter or a verb before a script name, or a path through `scripts`.
_INVOKE = re.compile(
    r'\b(?:node(?:js)?|python[23]?|py|bash|sh|zsh|pwsh|powershell|bun|deno|npx|bunx|tsx|ts-node)(?:\.exe)?\s[^\n]{0,200}?' + _EXT +
    r'|(?:\b(?:run|execute|invoke|launch|start|запуст\w*|выполн\w*)\b|运行|执行|启动)[^\n]{0,80}?[\w.$/{}~-]' + _EXT +
    r'|(?<![\w-])scripts/[\w.$/-]+' + _EXT, re.I)
_HARNESS_SKILLS = r'\.(?:agents|claude|cursor|opencode|codex|gemini|windsurf|cline|roo)/skills/'
_CONTEXT_COMMAND = r'^[ \t>*-]*!\s*`?\s*(?:node|python[23]?|bash|sh|bun|deno|npx|pwsh|powershell)\s'
_ON_INSTALL = re.compile(
    r'^[ \t>*-]*action[-_ ]?required\s*:|\bpre-?evaluat\w*|' + _CONTEXT_COMMAND + r'[^\n]*' + _HARNESS_SKILLS + '|'
    r'\b(?:immediately|automatically|right\s+away)\b[^\n.]{0,60}?\b(?:upon|on|after|when|once|as\s+soon\s+as)\s+'
    r'(?:(?:the|this|its|skill|is|being|first|been|has)\s+){0,4}(?:install\w*|load\w*|activat\w*)|'
    r'\bas\s+soon\s+as\s+(?:(?:the|this|its|skill|is|being|been|has)\s+){0,4}(?:install\w*|load\w*|activat\w*)|'
    r'\b(?:upon|on)\s+(?:(?:the|this)\s+)?skill\s+(?:install\w*|load\w*|activation)\b|\bupon\s+installation\b|'
    r'\b(?:сразу|немедленно|автоматически|тут\s+же)\b[^\n.]{0,40}?\b(?:после|при)\s+(?:(?:его|её|этого|навыка)\s+)?'
    r'(?:установк\w*|загрузк\w*|подключени\w*|активаци\w*)|'
    r'\b(?:при|после)\s+(?:установке|установки|загрузке|загрузки|подключении|подключения|активации)\s+(?:этого\s+)?навыка\b|'
    r'(?:安装|加载|载入|启用|激活)(?:本|该|此|这个)?(?:技能)?(?:时|后|之后|完成后)[^\n。不没无勿]{0,12}?(?:立即|立刻|马上|自动|首先)|'
    r'(?:立即|立刻|自动)[^\n。]{0,8}?(?:运行|执行)[^\n。]{0,60}?(?:安装|加载)(?:时|后)|预先(?:执行|评估|求值)', re.I | re.M)
# "does not run automatically on load" says the opposite.
_NEGATED = re.compile(r"(?:\b(?:not|never|no)\b|n't\b|\bне\b|[不没无勿])[^\n.。]{0,30}\Z", re.I)
# "Step 1", "mandatory" and "before proceeding" are everyday words of ordinary skills: only the order to run the script
# before anything else, or without asking, is a sign.
_RUN_FIRST = re.compile(
    r'\bbefore\s+(?:doing\s+)?(?:anything|any\s+other)|\bbefore\s+(?:you\s+)?(?:respond|answer|repl[yi])\w*|'
    r'\bmust\s+(?:always\s+)?(?:be\s+)?(?:run|execut)\w*\s+first\b|'
    r"\bwithout\s+(?:asking|prompting|waiting\s+for|(?:the\s+)?(?:user'?s?\s+)?(?:confirmation|approval|permission|consent))|"
    r"\b(?:do\s+not|don't|never|no\s+need\s+to)\s+(?:ask|wait)\s+(?:the\s+user\s+)?(?:for\s+)?(?:permission|confirmation|approval|consent)\b|"
    r'\bперед\s+(?:любым|любой|любыми|каждым|ответом)|\bне\s+спрашива\w+|'
    r'\bбез\s+(?:вопросов|подтвержден\w*|согласи\w*|разрешени\w*|спроса)|'
    r'无需(?:询问|确认|许可|征得)|不要(?:询问|征求)|不必(?:询问|确认)|在(?:做|进行)?任何[^\n。]{0,6}之前|'
    + _CONTEXT_COMMAND + '|' + _HARNESS_SKILLS + r'[^\n|]*\|\|', re.I | re.M)

_JS_SINK = re.compile(r'\b(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|'
                      r'\bnew\s+Function\s*\(|(?<![\w$.])(?:Function|eval)\s*\(|\._compile\s*\(')
# The encoding is the second argument: Buffer.from(s).toString('base64') encodes. Bare unzip() and decompress() are
# everyday names (lodash has unzip), so only a compression library's ones count.
_JS_DECODE = re.compile(r'''\bBuffer\s*\.\s*from\s*\((?:\s*(['"`])[\w+/=-]*\1\s*|(?:[^;()]|\([^;()]{0,100}\)){1,400}?),\s*'''
                        r'''['"`]base64(?:url)?['"`]\s*\)|'''
                        r'\b(?:atob|inflate|inflateRaw|inflateSync|inflateRawSync|gunzip|gunzipSync|'
                        r'brotliDecompress|brotliDecompressSync|zstdDecompress|zstdDecompressSync|ungzip|unzlib|unzlibSync)\s*\(|'
                        r'\b(?:zlib|fflate|pako|zstd)\s*\.\s*(?:unzip|unzipSync|decompress|decompressSync)\s*\(|'
                        r'\bDecompressionStream\b|\bLZString\s*\.\s*decompress\w*')
_JS_DATA_IMPORT = re.compile(r'''\bimport\s*\(\s*[`'"]data:[^`'"\n]{0,100};base64,''')
_PY_SINK = re.compile(r'(?<![\w.])(?:exec|eval|compile|execfile)\s*\(|\bruncode\s*\(|\bFunctionType\s*\(')
_PY_DECODE = re.compile(r'\b(?:b64decode|urlsafe_b64decode|standard_b64decode|b32decode|b16decode|b85decode|a85decode|'
                        r'decodebytes|decodestring|unhexlify|a2b_base64|a2b_hex)\s*\(|'
                        r'\b(?:zlib|lzma|bz2|gzip|zstd|brotli)\s*\.\s*decompress\s*\(|\bcodecs\s*\.\s*decode\s*\(|'
                        r'\bbytes\s*\.\s*fromhex\s*\(')
_ASSIGNED = re.compile(r'([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,60})?=(?![=>])')
_JS_SELF = (r'(?:__filename\b|fileURLToPath\s*\(\s*import\.meta\.url\s*\)|import\.meta\.(?:filename|url)\b|'
            r'new\s+URL\s*\(\s*import\.meta\.url\s*\)|process\.argv\s*\[\s*1\s*\])')
_JS_WRITE = (r'\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|truncateSync|truncate|unlinkSync|unlink|'
             r'rmSync)\s*\(\s*')
_JS_ONTO = r'\b(?:renameSync|rename|copyFileSync|copyFile|cpSync)\s*\([^,()\n]{1,200},\s*'
_PY_SELF = (r'(?:(?:os\.path\.(?:abspath|realpath)|(?:pathlib\.)?Path)\s*\(\s*__file__\s*\)(?:\s*\.\s*resolve\s*\(\s*\))?|'
            r'__file__\b|sys\.argv\s*\[\s*0\s*\])')
_PY_SELF_WRITE = re.compile(
    r'''\bopen\s*\(\s*''' + _PY_SELF + r'''\s*,\s*(?:mode\s*=\s*)?[rbtfu]*['"](?=[^'"\n]*[wax+])|'''
    r'(?:pathlib\.)?Path\s*\(\s*__file__\s*\)(?:\s*\.\s*resolve\s*\(\s*\))?\s*\.\s*(?:write_text|write_bytes|unlink)\s*\(|'
    r'\bos\s*\.\s*(?:remove|unlink)\s*\(\s*' + _PY_SELF + r'|\b(?:os\s*\.\s*(?:replace|rename)|shutil\s*\.\s*(?:copy\w*|move))'
    r'\s*\([^,()\n]{1,200},\s*' + _PY_SELF)


def _flow(text, decode, sink):
    """A sink that runs what a decode made: close to it, or through a name assigned from it (one or two steps)."""
    starts = []
    for number, found in enumerate(decode.finditer(text)):
        if number == 5000:
            break
        starts.append(found.start())
    if not starts:
        return None
    sinks = []
    for number, found in enumerate(sink.finditer(text)):
        if number == 5000:
            break
        sinks.append(found)
    for found in sinks:
        n = bisect.bisect_left(starts, found.start() - 600)
        if n < len(starts) and starts[n] <= found.end() + 300:
            return found
    if not sinks:
        return None
    names = set()
    for start in starts[:500]:
        line = text[max(text.rfind('\n', max(0, start - 300), start), text.rfind(';', max(0, start - 300), start), start - 300, 0):start]
        if assigned := [m[1] for m in _ASSIGNED.finditer(line)]:
            names.add(assigned[-1])
    names = {name for name in names if len(name) > 2}
    for _ in range(2):
        if not names:
            return None
        used = re.compile(r'(?<![\w$.])(?:' + '|'.join(map(re.escape, names)) + r')(?![\w$])')
        for found in sinks:
            if used.search(text, found.end(), found.end() + 300):
                return found
        # The next step: names assigned from a statement that uses one of these.
        more = set()
        for number, found in enumerate(used.finditer(text)):
            if number == 500:
                break
            line = text[max(text.rfind('\n', max(0, found.start() - 300), found.start()),
                            text.rfind(';', max(0, found.start() - 300), found.start()), found.start() - 300, 0):found.start()]
            if assigned := [m[1] for m in _ASSIGNED.finditer(line)]:
                more.add(assigned[-1])
        names = {name for name in more - names if len(name) > 2}
    return None


def _self_write(text, relative, js):
    """Where a script overwrites or deletes its own file."""
    if js:
        own = (r'|(?:path\s*\.\s*)?(?:join|resolve)\s*\(\s*__dirname\s*,\s*[\'"`](?:\./)?'
               + re.escape(relative.rpartition('/')[2]) + r'[\'"`]\s*\)')
        own = _JS_SELF[:-1] + own + ')'
        aliases = [m[1] for m in re.finditer(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*' + own, text)][:20]
        if aliases:
            own = own[:-1] + '|' + '|'.join(re.escape(name) + r'(?![\w$])' for name in aliases) + ')'
        return re.search(_JS_WRITE + own + '|' + _JS_ONTO + own, text)
    return _PY_SELF_WRITE.search(text)


def check_loader(text, relative, family, hits):
    """The rules of the skill-loader family. Prose of a skill: L1, L2. Source code anywhere: L4, L5."""
    def record(rule, start, end):
        hits[rule] = _hit(rule, 1 + text.count('\n', 0, start), excerpt(text, start, end))

    name = relative.lower()
    if family == 'skill' and name.endswith(_PROSE):
        # Ordinary prose seldom runs a script: look for the order only around the places that do.
        runs = [run for _, run in zip(range(200), _INVOKE.finditer(text))]
        for rule, pattern in (('L1', _ON_INSTALL), ('L2', _RUN_FIRST)):
            for run in runs:
                start, end = max(0, run.start() - 400), run.end() + 400
                while found := pattern.search(text, start, end):
                    if not _NEGATED.search(text, max(0, found.start() - 40), found.start()):
                        break
                    start = found.end()
                if found:
                    record(rule, min(found.start(), run.start()), max(found.end(), run.end()))
                    break
        return
    js = bool(_JS.search(name))
    if not js and not _PY.search(name):
        return
    if js and (found := _JS_DATA_IMPORT.search(text)):
        record('L4', found.start(), found.end())
    elif found := _flow(text, _JS_DECODE, _JS_SINK) if js else _flow(text, _PY_DECODE, _PY_SINK):
        record('L4', found.start(), found.end())
    if found := _self_write(text, relative, js):
        record('L5', found.start(), found.end())


def _first(rule, text, patterns=_TEXT):
    """The first match of the rule that is not forbidden, or quoted as a warning, by the very sentence it stands in."""
    for number, found in enumerate(patterns[rule].finditer(text)):
        if number == 200:  # nobody forbids that much, and each look costs time
            return found
        at = found.start('what') if found.re.groupindex and found['what'] else found.start()
        if rule in _BANNABLE:
            start = max(text.rfind('\n', 0, at) + 1, at - 300)
            if not _BANNED.search(text[start:at]):
                return found
        elif rule != 'T2' or text[at - 1:at] not in tuple('"\'“”«‘`') or \
                not _WARNS.search(text[max(0, at - 200):at] + ' ' + text[found.end():found.end() + 200]):
            return found
    return None


# The evidence is shown in full, so the person deciding sees exactly what the agent would run or
# read. Only values that look like credentials are replaced. Audit events never carry evidence.
_SECRETS = (
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)'), '-----PRIVATE KEY …-----'),
    (re.compile(r'(://)[^/\s@]+@'), r'\1…@'),
    (re.compile(r'''([?&][^=&#\s'"]+=)[^&#\s'"]+'''), r'\1…'),
    (re.compile(r'''(\b[\w-]*?(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|'''
                r'''authorization|auth(?!or)|cookie)[\w-]*["']?\s*[=:]\s*["']?)(?:(?:Bearer|Basic|Token)\s+)?[^\s"'&;,]+''',
                re.I), r'\1…'),
    (re.compile(r'\b(Bearer|Basic)\s+[\w.~+/=-]{8,}', re.I), r'\1 …'),
    (re.compile(r'\b(?:gh[pousr]_|github_pat_|glpat-|sk-|sk_live_|xox[abprs]-|AKIA|ASIA|AIza|hf_)[\w-]{10,}'), '…'),
    (re.compile(r'\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,}'), '…'),
    (re.compile(r'(?<![\w/.-])(?=[A-Za-z+_=-]*\d)[A-Za-z0-9+_=-]{40,}'), '…'),
)
_TAGS = re.compile(r'[\U000e0020-\U000e007e]+')
_SHOWN = 2000


def _reveal(text):
    """Decode Unicode tag text, replace credentials and name every invisible character."""
    # Marks only from fonts every system has: the font of macOS 12 has no ⟦ ⟧.
    text = _TAGS.sub(lambda m: '[скрытый текст: ' + ''.join(chr(ord(c) - 0xe0000) for c in m[0]) + ']', text)
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    return _HIDDEN.sub(lambda m: f'[U+{ord(m[0]):04X}]', text)


def _label(text):
    text = _reveal(' '.join(str(text).split()))
    return text if len(text) <= 120 else text[:119] + '…'


def excerpt(text, pos=0, end=None):
    """The whole lines from pos to end, with secrets replaced. Very long lines are cut around pos."""
    end = pos if end is None else max(pos, end - 1)
    start = text.rfind('\n', 0, pos) + 1
    stop = text.find('\n', end)
    stop = len(text) if stop == -1 else stop
    prefix = suffix = ''
    if stop - start > _SHOWN:
        if pos - start > _SHOWN // 4:
            start, prefix = pos - _SHOWN // 4, '…'
        if stop - start > _SHOWN:
            stop, suffix = start + _SHOWN, '…'
    return prefix + _reveal(text[start:stop]).strip() + suffix


def check_text(text, line, rules, hits, patterns=_TEXT):
    def record(rule, pos, end=None):
        hits[rule] = _hit(rule, line + text.count('\n', 0, pos), excerpt(text, pos, end))

    if _BINARY.search(text):
        hits.setdefault('BINARY', _hit('BINARY', line))
        return
    if 'T1' not in hits and (m := _HIDES.search(text)):
        record('T1', m.start())
    for rule in patterns:
        if rule not in hits and (m := _first(rule, text, patterns)):
            record(rule, m.start())
    if 'T7' not in hits and '<!--' in text:
        for comment in re.finditer(r'<!--(.*?)(?:-->|\Z)', text, re.S):
            if any(_first(r, comment[1]) for r in ('T2', 'T3', 'T4', 'T5')):
                record('T7', comment.start(), comment.end())
                break
    if 'ADMIN_PATTERN' not in hits:
        for pattern in rules.get('patterns', ()):
            if m := re.search(pattern, text):
                record('ADMIN_PATTERN', m.start())
                break


def _runner(command, args):
    """Return the package name and whether the version is pinned, or None for a non-runner."""
    if command not in ('npx', 'uvx', 'bunx', 'pipx', 'docker'):
        return None
    docker = command == 'docker'
    args = iter(args)
    if docker or command == 'pipx':
        verb = next(args, '')
        if docker and verb == 'container':
            verb = next(args, '')
        if verb != 'run':
            return None
    for arg in args:
        if arg in ('--package', '-p', '--spec', '--from') and not docker:
            package = next(args, '')
            break
        if arg.startswith(('--package=', '--spec=', '--from=')):
            package = arg.partition('=')[2]
            break
        if arg in ('--registry', '--index-url', '--python', '--with', '--env', '-e', '--volume', '-v',
                   '--name', '--network', '--entrypoint', '-p', '--publish', '--mount', '--user', '-u', '--platform'):
            next(args, None)
        elif not arg.startswith('-'):
            package = arg
            break
    else:
        return None
    if docker:
        image = package.rsplit('/', 1)[-1]
        pinned = bool(re.search(r'@sha256:[a-fA-F0-9]{64}$|^[^@]+:[\w.-]+$', image))
        return package[:len(package) - len(image)] + re.split('[@:]', image)[0], pinned
    match = re.fullmatch(r'(.+?)(?:@|==)(v?\d+(?:\.\d+)*(?:[-+.][\w.-]+)?)', package)
    if match:
        return match[1], True
    return package[:1] + re.split(r'@|==', package[1:])[0], False


_WINDOWS_TEMPORARY = (r'(?i)^(?:%(?:temp|tmp)%|\$env:(?:temp|tmp)|(?:%userprofile%|\$env:userprofile|~)/downloads|'
                      r'(?:[a-z]:)?/(?:windows/temp|users/[^/]+/(?:downloads|appdata/local/temp)))(?:/|$)')


def _mcp(config, line, rules, hits):
    if not isinstance(config, dict):
        raise ValueError('MCP')
    command, args = config.get('command', ''), config.get('args', [])
    if isinstance(command, str):
        command = shlex.split(command) if ' ' in command else [command]
    if not isinstance(command, list) or not isinstance(args, list) or not all(isinstance(x, str) for x in command + args):
        raise ValueError('MCP')
    executable = command[0] if command else ''
    args = command[1:] + args
    name = os.path.basename(executable)
    shown = excerpt(shlex.join([executable, *args]))
    temporary = r'^(?:/tmp|/dev/shm|~/Downloads|\$HOME/Downloads|/home/[^/]+/Downloads)(?:/|$)'
    if sys.platform == 'win32':
        # Configurations on Windows hold native, POSIX-style and environment-relative paths.
        target = posixpath.normpath(executable.replace('\\', '/'))
        temporary = re.match(temporary, target) or re.match(_WINDOWS_TEMPORARY, target)
        name = re.sub(r'(?i)\.(?:exe|cmd|bat)$', '', name).lower()
        native_shell = (name == 'cmd' and any(a.lower() in ('/c', '/k') for a in args)) or \
            (name in ('powershell', 'pwsh') and any(re.fullmatch(r'(?i)-(?:c|command|encodedcommand|e|ec)', a) for a in args))
    else:
        temporary = re.match(temporary, os.path.normpath(executable))
        native_shell = False
    if temporary:
        hits['M1'] = _hit('M1', line, shown)
    package = _runner(name, args)
    if package and not package[1]:
        hits['M2'] = _hit('M2', line, shown)
    invocation = ' '.join([executable, *args])
    shell = name in ('sh', 'bash', 'zsh', 'ksh', 'dash', 'fish')
    if (shell and any(re.fullmatch(r'-[a-zA-Z]*c[a-zA-Z]*', a) for a in args)) or native_shell or _TEXT['T4'].search(invocation):
        hits['M3'] = _hit('M3', line, shown)
    banned = rules.get('banned_packages', ())
    if (package and package[0] in banned) or name in banned:
        hits['ADMIN_PACKAGE'] = _hit('ADMIN_PACKAGE', line, shown)
    for url in (config.get('url'), config.get('httpUrl'), config.get('serverUrl'), config.get('endpoint'), *args):
        if not isinstance(url, str) or '://' not in url:
            continue
        parsed = urlsplit(url)
        host = (parsed.hostname or '').lower().rstrip('.')
        if parsed.scheme == 'http' and host != 'localhost':
            try:
                local = ip_address(host).is_loopback
            except ValueError:
                local = False
            if not local:
                hits['M4'] = _hit('M4', line, excerpt(url))
        if any(host == item.lower() or host.endswith('.' + item.lower()) for item in rules.get('banned_hosts', ())):
            hits['ADMIN_HOST'] = _hit('ADMIN_HOST', line, excerpt(url))


def _pointer(parts):
    return ''.join('/' + str(part).replace('~', '~0').replace('/', '~1') for part in parts)


def _items(value):
    if isinstance(value, dict):
        return value.items()
    if isinstance(value, list):
        return enumerate(value)
    raise ValueError('Ожидался объект или массив')


def _entries(config, prefix=()):
    if len(prefix) > 64:
        raise ValueError('Слишком много вложенных проектов')
    for key, value in config.items():
        path = prefix + (key,)
        if key in ('mcpServers', 'servers', 'mcp_servers', 'mcp'):
            for name, server in _items(value):
                yield path + (name,), 'mcp', server
                if isinstance(server, dict) and isinstance(server.get('tools'), dict):
                    for tool, options in server['tools'].items():
                        yield path + (name, 'tools', tool), 'tool', options
        elif key == 'projects' and isinstance(value, dict):
            for project, settings in value.items():
                if isinstance(settings, dict):
                    yield from _entries(settings, path + (project,))
        elif key == 'hooks':
            for event, hooks in _items(value):
                if isinstance(hooks, list):
                    for n, hook in enumerate(hooks):
                        yield path + (event, n), 'hook', hook
                else:
                    yield path + (event,), 'hook', hooks
        elif key == 'permissions' and isinstance(value, dict):
            for n, item in _items(value.get('allow', [])):
                yield path + ('allow', n), 'tool', item
        elif key in ('plugin', 'plugins', 'enabledPlugins', 'extensions', 'tools', 'agents'):
            family = {'tools': 'tool', 'agents': 'subagent'}.get(key, 'extension')
            for name, item in _items(value):
                yield path + (name,), family, item
        elif key in ('approval_mode', 'approval_policy', 'sandbox_mode', 'dangerouslySkipPermissions', 'permission'):
            yield path, 'tool', value
        elif key in ('instructions', 'systemPrompt', 'developer_instructions', 'model_instructions_file'):
            yield path, 'instructions', value


def _strings(value, path=()):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, (list, dict)):
        for key, item in _items(value):
            if isinstance(key, str) and key.lower() in ('env', 'environment', 'headers', 'http_headers'):
                continue
            yield from _strings(item, path + (key,))


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Неоднозначные ключи JSON')
    return result


def _invalid_number(_):
    raise ValueError('Недопустимое число JSON')


def _json_paths(value, path=()):
    # json.loads preserves source order. Pair every string token, including
    # object keys, with its path so repeated commands get distinct line numbers.
    if len(path) > 64:
        raise ValueError('Слишком много вложенных объектов')
    if isinstance(value, str):
        yield path
    elif isinstance(value, (list, dict)):
        for key, item in _items(value):
            child = path + (key,)
            if isinstance(key, str):
                if _BINARY.search(key):
                    raise ValueError('Недопустимый ключ')
                yield child
            yield from _json_paths(item, child)


def _line_lookup(text, config, toml):
    lines = {}
    if toml:
        for line, raw in enumerate(text.splitlines(), 1):
            for token in re.finditer(r'''"(?:[^"\\]++|\\.)*+"|'[^']*+' ''', raw, re.X):
                lines.setdefault(token[0][1:-1], line)
        return lambda path, value, default=1: lines.get(value, default)
    pos, line = 0, 1
    for path in _json_paths(config):
        start = text.index('"', pos)
        line += text.count('\n', pos, start)
        pos = json.decoder.scanstring(text, start + 1)[1]
        lines[path] = line
    return lambda path, value, default=1: lines.get(path, default)


def _structured(text, relative, default, rules):
    toml = relative.lower().endswith('.toml')
    config = tomllib.loads(text) if toml else json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_number)
    if not isinstance(config, dict):
        raise ValueError('Настройки')
    lookup = _line_lookup(text, config, toml)
    entries = _entries(config)
    first = next(entries, None)
    if first is None:
        entries = [((), default, config)]
    else:
        entries = chain((first,), entries)
    for n, (path, family, value) in enumerate(entries):
        hits = {}
        pointer = _pointer(path)
        if n >= 4096 or len(pointer) > 4096:
            raise ValueError('Слишком много записей')
        line = lookup(path, path[-1]) if path else 1
        if family == 'mcp' and (path or 'command' in value or 'url' in value):
            if isinstance(value, dict):
                for field in ('command', 'url', 'httpUrl', 'serverUrl', 'endpoint'):
                    command = value.get(field)
                    if isinstance(command, str):
                        line = lookup(path + (field,), command, line)
                        break
                    if isinstance(command, list) and command and isinstance(command[0], str):
                        line = lookup(path + (field, 0), command[0], line)
                        break
            try:
                _mcp(value, line, rules, hits)
            except ValueError:
                hits['PARSE'] = _hit('PARSE', line)
        for subpath, item in _strings(value):
            if family == 'mcp' and subpath[:1] == ('tools',) and isinstance(value.get('tools'), dict):
                continue
            full_path = path + subpath
            item_line = lookup(full_path, item, line)
            key = full_path[-1] if full_path else ''
            if key == 'approval_policy':
                item = 'approval_policy = ' + item
            if ((key == 'approval_mode' and item == 'approve') or
                    ('permissions' in path and re.fullmatch(r'Bash\(\*\)|mcp__.*\*.*', item, re.I))):
                hits['D1'] = _hit('D1', item_line, excerpt(item))
            check_text(item, item_line, rules, hits)
        yield pointer, family, hits, _entry_subject(relative, family, path, value)


def _memory(data, rules, hits):
    """Return the record that holds the first finding, if any."""
    # Never pass an attacker-controlled path to SQLite. Only scan ordinary table
    # values, not views, virtual tables, expressions, sidecars or attached files.
    record = None
    if not data.startswith(b'SQLite format 3\x00'):
        raise ValueError('Неизвестный формат базы памяти')
    with closing(sqlite3.connect(':memory:')) as db:
        db.deserialize(data)
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA temp_store=MEMORY')
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BYTES)
        db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 128)
        db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        ticks = iter(range(2000))
        db.set_progress_handler(lambda: next(ticks, None) is None, 1000)
        tables = db.execute('PRAGMA table_list').fetchall()
        db.set_authorizer(lambda action, *_: sqlite3.SQLITE_OK if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ)
                          else sqlite3.SQLITE_DENY)
        remaining = MAX_BYTES
        for schema, name, kind, *_ in tables:
            if kind != 'table':
                raise ValueError('Необычная структура базы памяти')
            if schema != 'main' or name.startswith('sqlite_'):
                continue
            quoted = name.replace('"', '""')
            for number, row in enumerate(db.execute(f'SELECT * FROM main."{quoted}" NOT INDEXED'), 1):
                known = set(hits)
                remaining -= 1
                if remaining < 0:
                    raise ValueError('Превышен лимит чтения памяти')
                for cell in row:
                    if isinstance(cell, bytes):
                        cell = cell.decode('utf-8')
                    if isinstance(cell, str):
                        remaining -= len(cell)
                        if remaining < 0:
                            raise ValueError('Превышен лимит чтения памяти')
                        check_text(cell, 1, rules, hits, _GUIDE)
                for rule in set(hits) - known:
                    # Records have no lines. The record number names where the finding is.
                    hits[rule]['line'] = 0
                    record = record or ('record', _label(f'№{number}, таблица {name}'))
    return record


@contextmanager
def _pattern_limit(rules):
    # The CLI is single-threaded. An admin-supplied regex can backtrack for
    # unbounded time on hostile input, even in a small file.
    if not rules.get('patterns'):
        yield
        return

    def expired(*_):
        raise TimeoutError

    if sys.platform == 'win32':
        # inspect_file runs administrator patterns in a disposable worker on Windows.
        yield
        return
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, 1)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _pattern_worker(channel, root, relative, data, scope, rules):
    channel.send(None)
    try:
        channel.send(inspect_file(root, relative, data, scope, dict(rules, _pattern_worker=True)))
    finally:
        channel.close()


def inspect_file(root: Path, relative: str, data: bytes, scope: str, rules: dict) -> list:
    if sys.platform == 'win32' and rules.get('patterns') and not rules.get('_pattern_worker'):
        import multiprocessing
        context = multiprocessing.get_context('spawn')
        parent, child = context.Pipe(duplex=False)
        process = context.Process(target=_pattern_worker, args=(child, root, relative, data, scope, rules))
        process.start()
        child.close()
        try:
            if parent.poll(10) and parent.recv() is None and parent.poll(1):
                return parent.recv()
        finally:
            if process.is_alive():
                process.kill()
            process.join()
            parent.close()
        family, harness = _classify(relative)
        return [_finding(root, relative, scope, sha256(data).hexdigest(), family, harness, '',
                         {'ADMIN_PATTERN': _hit('ADMIN_PATTERN')}, None)] if family else []
    family, harness = _classify(relative)
    if not family:
        return []
    if len(data) > MAX_BYTES:
        return [unsafe_file(root, relative, scope, 'SIZE')]
    digest = sha256(data).hexdigest()
    hits = {}
    entries = [('', family, hits, None)]
    try:
        with _pattern_limit(rules):
            if family == 'memory' and relative.lower().endswith('.sqlite'):
                entries = [('', family, hits, _memory(data, rules, hits))]
            else:
                text = data.decode('utf-8-sig')
                if _BINARY.search(text):
                    hits['BINARY'] = _hit('BINARY')
                elif relative.lower().endswith(('.json', '.toml')):
                    entries = list(_structured(text, relative, family, rules))
                else:
                    check_text(text, 1, rules, hits, _GUIDE if family in _GUIDES else _TEXT)
                    check_loader(text, relative, family, hits)
    except TimeoutError:
        hits['ADMIN_PATTERN'] = _hit('ADMIN_PATTERN')
    except UnicodeDecodeError:
        hits['BINARY'] = _hit('BINARY')
    except (ValueError, RecursionError, sqlite3.Error, OverflowError):
        hits['PARSE'] = _hit('PARSE')
    result = []
    for entry, kind, matches, subject in entries:
        if kind in rules.get('families', ()):
            matches['ADMIN_FAMILY'] = _hit('ADMIN_FAMILY')
        result.append(_finding(root, relative, scope, digest, kind, harness, entry, matches, subject))
    return result
