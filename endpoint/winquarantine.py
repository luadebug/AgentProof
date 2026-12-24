"""Pinned-parent quarantine moves and ReplaceFileW configuration-entry edits."""
import contextlib
import ctypes
import os
from pathlib import Path
import secrets
import shutil
import stat
import winfiles
import winipc

K = winipc.K
K.ReplaceFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                          ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]


def read(path):
    with winfiles.pinned(path) as handle:
        info = os.stat(path, follow_symlinks=False)
        from control_scan import MAX_BYTES
        buffer = ctypes.create_string_buffer(MAX_BYTES + 1)
        count = ctypes.c_ulong()
        if not K.ReadFile(handle, buffer, MAX_BYTES + 1, ctypes.byref(count), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if count.value > MAX_BYTES:
            raise ValueError('Файл слишком большой.')
        return buffer.raw[:count.value], info


def same(before, after):
    return os.path.samestat(before, after) and (before.st_mtime_ns, before.st_size) == (after.st_mtime_ns, after.st_size)


def save(path, data):
    with path.open('xb') as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    winfiles.private(path)


def replace(path, expected, data):
    import quarantine as common
    temp = path.with_name('.agentproof-' + secrets.token_hex(16))
    backup = path.with_name('.agentproof-' + secrets.token_hex(16))
    with winfiles.pinned(path.parent, directory=True):
        save(temp, data)
        try:
            if not same(expected, read(path)[1]):
                raise ValueError('Файл изменился. Обновите результаты проверки.')
            if not K.ReplaceFileW(str(path), str(temp), str(backup), 0, None, None):
                raise ctypes.WinError(ctypes.get_last_error())
            if not same(expected, read(backup)[1]):
                if common.sha(read(path)[0]) != common.sha(data):
                    raise ValueError('Конфликт восстановления. Оригинал сохранён: ' + str(backup))
                if not K.ReplaceFileW(str(path), str(backup), None, 0, None, None):
                    raise ctypes.WinError(ctypes.get_last_error())
                raise ValueError('Файл изменился. Обновите результаты проверки.')
            backup.unlink()
        finally:
            temp.unlink(missing_ok=True)


def swap(path, temp, info):
    """Put new contents in place of a file of the vault: ReplaceFileW keeps its access list for the way back."""
    os.chmod(path, stat.S_IWRITE)
    if not K.ReplaceFileW(str(path), str(temp), None, 0, None, None):
        raise ctypes.WinError(ctypes.get_last_error())
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    os.chmod(path, info.st_mode)


def quarantine(vault, hit):
    import quarantine as common
    file, path = Path(hit['path']), common.target(hit)
    if not hit['sha256']:
        raise ValueError('Объект нельзя безопасно переместить. Проверьте его вручную.')
    structured = bool(hit['entry']) and path.suffix.lower() in {'.json', '.toml'} and path == file
    if structured:
        common.idle(hit['harness'])
    item = dict(hit, id=secrets.token_hex(16), original=str(path), structured=structured)
    folder = vault / item['id']
    # A pin inside the moved directory would share-lock the move itself; the pinned parent covers it.
    inner = contextlib.nullcontext() if path != file else winfiles.pinned(file.parent, directory=True)
    with inner, winfiles.pinned(path.parent, directory=True):
        data, st = read(file)
        if common.sha(data) != hit['sha256']:
            raise ValueError('Файл изменился. Обновите результаты проверки.')
        if structured:
            updated = common.without_entry(data, hit['entry'], path.suffix.lower() == '.toml')
            item['after'] = common.sha(updated)
        folder.mkdir()
        winfiles.private(folder)
        save(folder / 'record.json', common.record(item))
        backup = folder / 'original'
        if structured:
            save(backup, data)
            replace(file, st, updated)
        else:
            with winfiles.pinned(folder, directory=True):
                os.rename(path, backup)  # Windows rename refuses an existing destination.
                try:
                    moved = backup / file.relative_to(path) if path != file else backup
                    check, actual = read(moved)
                    if not same(st, actual) or common.sha(check) != hit['sha256']:
                        raise ValueError('Файл изменился. Обновите результаты проверки.')
                except (OSError, ValueError):
                    os.rename(backup, path)
                    raise
    return item


def restore(vault, item):
    import quarantine as common
    path = Path(item['original'])
    backup = vault / item['id'] / 'original'
    with winfiles.pinned(path.parent, directory=True), winfiles.pinned(backup.parent, directory=True):
        if item['structured']:
            common.idle(item['harness'])
        try:
            data, st = read(path)
        except FileNotFoundError:
            if item['structured']:
                raise ValueError('Файл настроек удалён. Восстановите его вручную из карантина.') from None
            os.rename(backup, path)
        else:
            if not item['structured'] or common.sha(data) != item['after']:
                raise ValueError('Конфликт восстановления. SHA-256 в карантине: ' + item['sha256'] +
                                 '. SHA-256 на диске: ' + common.sha(data))
            original = read(backup)[0]
            if common.sha(original) != item['sha256']:
                raise ValueError('Повреждена резервная копия.')
            replace(path, st, original)
    shutil.rmtree(backup.parent)
