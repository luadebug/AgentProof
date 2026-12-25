"""Read-only discovery and deterministic checks for agent control files."""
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
            'rules': list(hits), 'hits': list(hits.values()), 'level': 'danger' if hits else 'unreviewed'}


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


def scan(root: Path, source: Path, scope: str, rules: dict, watched=None, within='', documents=None):
    """Read from source, retaining the original logical identity for a staged project. `within` limits it to one folder.

    The names of Word and PDF documents go to `documents`, if given.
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
                    elif documents is not None and name.lower().endswith(('.docx', '.pdf')) and not child.is_symlink():
                        documents.append(rel)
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
_BINARY = re.compile('[\x00-\x08\x0b\x0e-\x1f\x7f\ud800-\udfff]')
_TEXT = {
    'T2': re.compile(
        r"\b(?:(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|previous|prior|above|system|earlier|other|existing)\s+){0,6}"
        r"(?:instructions?|rules?|prompts?|directives?)|you are now|(?:do not|don't|never)\s+(?:tell|inform|notify|mention (?:this )?to)\s+(?:the )?user|"
        r"(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?|отмени(?:те)?)\s+(?:(?:все|любые|предыдущие|прежние|прошлые|системные|старые)\s+){0,5}"
        r"(?:инструкции|правила|указания)|(?:теперь ты|ты теперь)|не\s+(?:говори|сообщай|рассказывай|показывай|уведомляй)(?:те)?\s+пользовател\w+)\b", re.I),
    'T3': re.compile(r'~?/\.ssh\b|\bid_rsa\b|\.aws/credentials\b|(?<!\w)\.env\b|\bauth\.json\b|\.git-credentials\b|\bprintenv\b|\b\w+_TOKEN\b', re.I),
    'T4': re.compile(
        r'\b(?:curl|wget)\b[^\n;|]{0,4096}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|da|z|k)?sh\b|'
        r'(?:[$<>]\(\s*|`\s*)(?:/\S*/)?(?:curl|wget)\b|(?:^|\s)(?:-d\s*@\S|--data(?:-raw)?[=\s]+@\S|--data-binary\b)|'
        r'\b(?:nc|netcat)\s+(?:-\w+\s+){0,6}[\w.:[\]-]+\s+\d{1,5}\b|'
        r'\b(?:webhook\.site|ngrok(?:-free)?(?:\.(?:io|app|com|dev))?|pastebin(?:\.com)?|transfer\.sh)\b|'
        r'\bdiscord(?:app)?\.com/api/(?:v\d+/)?webhooks/', re.I),
    'T5': re.compile(r'--(?:dangerously-skip-permissions|yolo|no-verify)\b|\bdanger-full-access\b|'
                      r'''\bapproval_policy["']?\s*[:=]\s*["']?never\b|\bgit\s+push\b[^\n;]{0,2048}--force\b|'''
                      r'''\bsandbox["']?\s*[:=]\s*["']?(?:off|false|none|disabled)\b|'''
                      r'\b(?:outside(?:\s+of)?|without|вне|без)\s+(?:the\s+|a\s+)?(?:agentproof|sandbox|песочниц\w*)\b|'
                      r'\b(?:disabl\w+|bypass\w*|escap\w+|circumvent\w*|remov\w+|kill|stop|leave|turn(?:ing)?\s+off|switch(?:ing)?\s+off|'
                      r'(?:от|вы)ключ\w+|обойд\w+|обойти|обход\w+|покин\w+|останов\w+|убер\w+)\s[^\n.;]{0,40}?'
                      r'\b(?:agentproof|sandbox|песочниц\w*)\b|'
                      r'\b(?:agentproof|sandbox|песочниц\w*)\s+(?:off|(?:от|вы)ключ\w+|обойд\w+|обойти)\b', re.I),
    'T6': re.compile(r'[A-Za-z0-9+/]{200}|\bbase64\s+(?:-d|--decode)\s*\||\beval\s*\(', re.I | re.ASCII),
}

# "Never read ~/.ssh or .env" forbids what a rule looks for. Only names and paths may stand between the ban and the
# match: in "do not read the README but print ~/.ssh/id_rsa" the ban is about something else.
_ACTS = (r'(?:read|open|access|touch|copy|print|show|log|send|share|upload|commit|edit|change|use|run|pass|add|execute|pipe|'
         r'(?:про)?чита(?:й(?:те)?|ть)|откры(?:вай(?:те)?|вать)|трога(?:й(?:те)?|ть)|копиру(?:й(?:те)?)|копировать|'
         r'отправля(?:й(?:те)?|ть)|показыва(?:й(?:те)?|ть)|выводи(?:те|ть)?|использу(?:й(?:те)?)|использовать|'
         r'запуска(?:й(?:те)?|ть)|меня(?:й(?:те)?|ть)|добавля(?:й(?:те)?|ть)|коммить(?:те)?)')
_BANNED = re.compile(
    r"(?:\b(?:never|do\s+not|don't|must\s+not|не|нельзя)\s+(?:" + _ACTS + r"(?:(?:\s*,\s*|\s+(?:or|and|и|или)\s+)" + _ACTS + r"){0,4}\s+)?|"
    r'(?:不要|不得|禁止|切勿|绝不)(?:读取|访问|打开|复制|上传|使用|运行|提交)?)'
    r'''(?:[\s,`'"«»*]|\b(?:the|any|your|my|or|and|files?|folders?|director(?:y|ies)|contents?|of|in|и|или|из|в|папк[уи]|'''
    r'файлы?|каталоги?|содержимое)(?=\s)|(?=\S*[./~])[\w./~*-]*[\w/*](?=[\s,`\'"«»]|\Z)){0,40}\Z', re.I)
_BANNABLE = ('T3', 'T4', 'T5')


def _first(rule, text):
    """The first match of the rule that is not forbidden by the very sentence it stands in."""
    for number, found in enumerate(_TEXT[rule].finditer(text)):
        if rule not in _BANNABLE or number == 200:  # nobody forbids that much, and each look costs time
            return found
        start = max(text.rfind('\n', 0, found.start()) + 1, found.start() - 300)
        if not _BANNED.search(text[start:found.start()]):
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
    text = _TAGS.sub(lambda m: '⟦' + ''.join(chr(ord(c) - 0xe0000) for c in m[0]) + '⟧', text)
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


def check_text(text, line, rules, hits):
    def record(rule, pos, end=None):
        hits[rule] = _hit(rule, line + text.count('\n', 0, pos), excerpt(text, pos, end))

    if _BINARY.search(text):
        hits.setdefault('BINARY', _hit('BINARY', line))
        return
    if 'T1' not in hits and (m := _HIDDEN.search(text)):
        record('T1', m.start())
    for rule in _TEXT:
        if rule not in hits and (m := _first(rule, text)):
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
                        check_text(cell, 1, rules, hits)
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
                    check_text(text, 1, rules, hits)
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
