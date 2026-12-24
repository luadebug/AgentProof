"""Keep originals out of sessions. Only explicit quarantine and restore edit the source."""
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tomllib

from control_scan import MAX_BYTES

PROC = Path('/proc')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def components(pointer):
    return [p.replace('~1', '/').replace('~0', '~') for p in pointer[1:].split('/')]


def without_entry(data, pointer, toml):
    """For TOML accept only removal of a complete, independently parseable table."""
    text = data.decode('utf-8-sig')
    doc = tomllib.loads(text) if toml else json.loads(text)
    keys = components(pointer)
    obj = doc
    for key in keys[:-1]:
        obj = obj[int(key)] if isinstance(obj, list) else obj[key]
    del obj[int(keys[-1]) if isinstance(obj, list) else keys[-1]]
    if not toml:
        return (json.dumps(doc, ensure_ascii=False, indent=2) + '\n').encode()
    # Parse headers with tomllib: dotted and quoted server names are not interchangeable.
    kept = []
    skip = False
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith('['):
            try:
                header = tomllib.loads(line)
            except tomllib.TOMLDecodeError:
                pass
            else:
                skip = True
                for key in keys:
                    if not isinstance(header, dict) or key not in header:
                        skip = False
                        break
                    header = header[key]
        if not skip:
            kept.append(line)
    result = ''.join(kept)
    if tomllib.loads(result) != doc:
        raise ValueError('Не удалось безопасно отделить запись TOML. Измените её вручную.')
    return result.encode()


def process_names():
    if sys.platform == 'win32':
        import winprocess
        return [process['name'] for process in winprocess.processes()]
    if sys.platform == 'darwin':
        # ps asks libproc for executable names, never prompts or environment variables.
        output = subprocess.check_output(['/bin/ps', '-axo', 'comm='], text=True)
        return [Path(executable.strip()).name.lower() for executable in output.splitlines()]
    names = []
    for proc in PROC.glob('[0-9]*'):
        try:
            names.append((proc / 'comm').read_text().strip().lower())
        except (OSError, UnicodeError):
            continue
    return names


def idle(harness):
    names = {'claude': 'claude', 'codex': 'codex', 'cursor': 'cursor', 'gemini': 'gemini',
             'omp': 'omp', 'opencode': 'opencode', 'vs code': 'code', 'vscode': 'code'}
    check = {v for k, v in names.items() if k in harness.lower()}
    for name in process_names():
        if name in check:
            raise ValueError(f'Закройте {name} и повторите операцию.')


@contextmanager
def parent(path):
    """Anchor the operation at a pinned directory, not a re-resolved path."""
    if not path.is_absolute() or '..' in path.parts or not path.name:
        raise ValueError('Недопустимый путь.')
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_at(fd, name):
    with os.fdopen(os.open(name, os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            raise ValueError('Нужна повторная проверка файла.')
        data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError('Файл слишком большой.')
        return data, st


def rename(src, name, dst, target, exchange=False):
    # Never overwrite a file created after the conflict check. RENAME_EXCHANGE lets
    # us check the displaced inode before we commit an in-place config edit.
    libc = ctypes.CDLL(None, use_errno=True)
    operation = libc.renameatx_np if sys.platform == 'darwin' else libc.renameat2
    flags = (2 if exchange else 4) if sys.platform == 'darwin' else (2 if exchange else 1)
    if operation(src, os.fsencode(name), dst, os.fsencode(target), flags):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def replace(fd, name, old, data):
    temp = '.agentproof-' + secrets.token_hex(16)
    out = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), old.st_mode & 0o777)
            os.fsync(stream.fileno())
        rename(fd, temp, fd, name, True)
        moved = os.stat(temp, dir_fd=fd, follow_symlinks=False)
        if not os.path.samestat(old, moved) or (old.st_mtime_ns, old.st_size) != (moved.st_mtime_ns, moved.st_size):
            rename(fd, temp, fd, name, True)
            raise ValueError('Файл изменился. Обновите результаты проверки.')
    finally:
        os.unlink(temp, dir_fd=fd)
    os.fsync(fd)


def target(finding):
    path = Path(finding['path'])
    if finding['family'] == 'skill':
        parts = Path(finding['relative']).parts
        if 'skills' in parts and len(parts) > parts.index('skills') + 2:
            return Path(finding['root']).joinpath(*parts[:parts.index('skills') + 2])
        if path.name == 'SKILL.md' and path.parent != Path(finding['root']):
            return path.parent
    return path


LOCKED = b'AgentProof quarantine\n'


def rewrite(path, info, convert):
    """Replace the contents of a file in the vault in one step and keep its permissions and time."""
    temp = path.with_name('.agentproof-' + secrets.token_hex(16))
    try:
        with path.open('rb') as src, temp.open('xb') as dst:
            if not convert(src, dst):
                return
            dst.flush()
            os.fsync(dst.fileno())
        if sys.platform == 'win32':
            import winquarantine
            winquarantine.swap(path, temp, info)
        else:
            shutil.copystat(path, temp)
            os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def convert_all(backup, convert):
    """Convert every file of a backup. Repeating it after a failure continues where it stopped."""
    folders = [folder for folder, _, _ in os.walk(backup)]
    files = [backup]
    for folder in folders:
        mode = os.stat(folder).st_mode
        if sys.platform != 'win32' and mode & 0o700 != 0o700:
            os.chmod(folder, mode | 0o700)  # a read-only folder: its files are replaced, then it is read-only again
        try:
            times = os.stat(folder)
            for file in [Path(entry.path) for entry in os.scandir(folder)]:
                info = file.lstat()
                if stat.S_ISREG(info.st_mode):
                    rewrite(file, info, convert)
            os.utime(folder, ns=(times.st_atime_ns, times.st_mtime_ns))
        finally:
            if sys.platform != 'win32' and mode & 0o700 != 0o700:
                os.chmod(folder, mode)
    if not folders and stat.S_ISREG(backup.lstat().st_mode):
        rewrite(backup, backup.lstat(), convert)


def scramble(src, dst):
    size = 1 << 16
    pad = int.from_bytes(hashlib.shake_256(LOCKED).digest(size), 'little')
    while data := src.read(size):
        mask = pad & ((1 << 8 * len(data)) - 1)
        dst.write((int.from_bytes(data, 'little') ^ mask).to_bytes(len(data), 'little'))
    return True


def lock(backup):
    """Make a quarantined file unreadable for an agent that walks the disk without AgentProof.

    File rights cannot do it: such an agent runs as the same user. This is no secret either, the way back is
    here: it stops reading or loading the file by accident, as the quarantine of an antivirus does.
    """
    def convert(src, dst):
        if src.read(len(LOCKED)) == LOCKED:
            return False
        src.seek(0)
        dst.write(LOCKED)
        return scramble(src, dst)
    convert_all(backup, convert)


def unlock(backup):
    convert_all(backup, lambda src, dst: src.read(len(LOCKED)) == LOCKED and scramble(src, dst))


def quarantine(vault, hit):
    item = move(vault, hit)
    try:
        lock(vault / item['id'] / 'original')
    except OSError:
        restore(vault, item)
        raise
    return item


def record(item):
    """What a person needs for a recovery by hand. The dangerous lines stay out of the readable file."""
    return json.dumps({key: value for key, value in item.items() if key != 'hits'}).encode()


def move(vault, hit):
    if sys.platform == 'win32':
        import winquarantine
        return winquarantine.quarantine(vault, hit)
    file = Path(hit['path'])
    path = target(hit)
    if not hit['sha256']:
        raise ValueError('Объект нельзя безопасно переместить. Проверьте его вручную.')
    structured = bool(hit['entry']) and path.suffix.lower() in {'.json', '.toml'} and path == file
    if structured:
        idle(hit['harness'])
    item = dict(hit, id=secrets.token_hex(16), original=str(path), structured=structured)
    folder = vault / item['id']
    with parent(file) as fd, parent(path) as src:
        data, st = read_at(fd, file.name)
        if sha(data) != hit['sha256']:
            raise ValueError('Файл изменился. Обновите результаты проверки.')
        if structured:
            new = without_entry(data, hit['entry'], path.suffix.lower() == '.toml')
            item['after'] = sha(new)
        folder.mkdir(mode=0o700)
        # Recovery metadata is durable before the original changes, even if the app exits.
        save(folder / 'record.json', record(item))
        backup = folder / 'original'
        if structured:
            save(backup, data)
            replace(fd, file.name, st, new)
        else:
            with parent(backup) as dst:
                rename(src, path.name, dst, 'original')
                try:
                    with parent(backup / file.relative_to(path)) as check:
                        if sha(read_at(check, file.name if path != file else 'original')[0]) != hit['sha256']:
                            raise ValueError('Файл изменился. Обновите результаты проверки.')
                except (OSError, ValueError):
                    rename(dst, 'original', src, path.name)
                    raise
                os.fsync(dst)
                os.fsync(src)
    return item


def save(path, data):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    with parent(path) as fd:
        os.fsync(fd)


def restore(vault, item):
    backup = vault / item['id'] / 'original'
    try:
        unlock(backup)
        put_back(vault, item)
    except (OSError, ValueError):
        if backup.exists():
            lock(backup)
        raise


def put_back(vault, item):
    if sys.platform == 'win32':
        import winquarantine
        return winquarantine.restore(vault, item)
    path = Path(item['original'])
    backup = vault / item['id'] / 'original'
    with parent(path) as fd, parent(backup) as src:
        if item['structured']:
            idle(item['harness'])
        try:
            data, st = read_at(fd, path.name)
        except FileNotFoundError:
            if item['structured']:
                raise ValueError('Файл настроек удалён. Восстановите его вручную из карантина.') from None
            rename(src, 'original', fd, path.name)
            os.fsync(fd)
        else:
            if not item['structured'] or sha(data) != item['after']:
                raise ValueError('Конфликт восстановления. SHA-256 в карантине: ' + item['sha256'] +
                                 '. SHA-256 на диске: ' + sha(data))
            original = read_at(src, 'original')[0]
            if sha(original) != item['sha256']:
                raise ValueError('Повреждена резервная копия.')
            replace(fd, path.name, st, original)
    shutil.rmtree(backup.parent)
