"""Host-side session disk operations. Inputs to the merge are private, pinned copies."""
from difflib import SequenceMatcher
import json
import os
from pathlib import Path
import subprocess
import sys


def merge(base, employee, agent):
    """Only combine unambiguous whole-line edits. Keep both files for other formats or ambiguous changes."""
    versions = []
    for path in (base, employee, agent):
        if path.stat().st_size > 256 * 1024:
            return False
        data = path.read_bytes()
        if b'\0' in data:
            return False
        try:
            lines = data.decode('utf-8').splitlines(keepends=True)
        except UnicodeError:
            return False
        if len(lines) > 3000:
            return False
        versions.append(lines)
    original, left, right = versions
    changes = []
    for lines in (left, right):
        for tag, i, j, lo, hi in SequenceMatcher(None, original, lines, autojunk=False).get_opcodes():
            if tag != 'equal':
                changes.append((i, j, lines[lo:hi]))
    result, pos, last = [], 0, None
    for edit in sorted(changes):
        if edit == last:
            continue
        start, stop, replacement = edit
        if start < pos or (last and start == last[0]):
            return False
        result.extend(original[pos:start])
        result.extend(replacement)
        pos, last = stop, edit
    result.extend(original[pos:])
    employee.write_bytes(''.join(result).encode('utf-8'))
    return True


def show(folder):
    if sys.platform == 'win32':
        os.startfile(folder)
    else:
        program = '/usr/bin/open' if sys.platform == 'darwin' else '/usr/bin/xdg-open'
        subprocess.Popen([program, folder], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)


if __name__ == '__main__':
    if sys.argv[1] == 'show':
        show(sys.argv[2])
        print('{}')
    else:
        print(json.dumps({'merged': merge(*map(Path, sys.argv[2:]))}))
