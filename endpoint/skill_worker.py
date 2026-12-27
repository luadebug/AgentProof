"""Runs the Cisco AI Defense skill scanner. Started by skill_scan.py in the scanner's own pixi environment.

Only its local rules: pattern and YARA signatures and data-flow analysis of the scripts. No model, no online service.
"""
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import sys
import threading

POLICY = 'balanced'
# Its serious findings that ordinary skills have: starting a program from Python, find -exec, "while True", a connection
# string of a local test database. Shown as remarks. The rules that see downloads, uploads and stolen keys stay serious.
REMARKS = ('COMMAND_INJECTION_OS_SYSTEM', 'COMMAND_INJECTION_SHELL_TRUE', 'COMPOUND_FIND_EXEC',
           'RESOURCE_ABUSE_INFINITE_LOOP', 'SECRET_CONNECTION_STRING')
# A subprocess call in a Python example of the instructions is a remark too, but the scanner joins it with this rule about
# the same line and gives it that rule's severity. Anything else serious on the line keeps it serious.
EXAMPLE, JOINED = 'MDBLOCK_PYTHON_SUBPROCESS', 'ACTIVE_DYNAMIC_EXECUTION'


def serious(finding):
    """From HIGH on the scanner itself calls a skill unsafe. MEDIUM is a remark, the rest is about style."""
    joined = (finding.metadata or {}).get('deduped_rule_severities', {})
    return finding.severity.value != 'MEDIUM' and not (
        finding.rule_id == EXAMPLE and {rule for rule, level in joined.items() if level in ('HIGH', 'CRITICAL')} <= {JOINED})


def describe(output):
    """What skill_scan.py needs to know, written by the build."""
    # The version names the kept results, so it changes with the policy.
    policy = f'{POLICY}-{sha256(" ".join((*REMARKS, EXAMPLE, JOINED)).encode()).hexdigest()[:8]}'
    settings = {'python': sys.executable, 'version': f"{version('cisco-ai-skill-scanner')}/{version('yara-x')}/{policy}"}
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(json.dumps(settings), encoding='utf-8')


def physical(text, line, snippet, relative):
    """The line of SKILL.md that LINE of a finding means. Before 2.1 the engine counts the lines of its text after the
    front matter (RELATIVE), the way its loader cuts it, and the lines of the whole file where it reads that. Only the
    snippet tells the two apart: a finding moves when its snippet is on the line of the text and not on the line of
    the file. Some snippets are not the text of the line (hidden characters decoded), so without that sign it stays."""
    parts = text.split('---', 2)
    if not relative or not line or not text.lstrip().startswith('---') or len(parts) < 3:
        return line
    offset = text[:len(text) - len(parts[2].lstrip())].count('\n')
    lines = text.split('\n')
    snippet = (snippet or '').strip()

    def on(number):
        return number <= len(lines) and snippet in lines[number - 1]

    return line + offset if snippet and on(line + offset) and not on(line) else line


OWN = Path(sys.prefix).resolve()
allowed = threading.local()


def local_only(event, args):
    """Skills are read, never run, and nothing about them leaves the computer: hold the scanner to that."""
    if event == 'subprocess.Popen':
        # It evaluates its rules in a program of its own package.
        if Path(str(args[0] or args[1]).strip('"')).resolve().is_relative_to(OWN):
            allowed.start = True
            return
        raise PermissionError(event)
    if event == '_winapi.CreateProcess':
        # Python 3.13 reports a garbled command line here. Popen raises this event right after its own.
        if getattr(allowed, 'start', False):
            allowed.start = False
            return
        raise PermissionError(event)
    if event in ('socket.connect', 'socket.getaddrinfo', 'socket.sendto', 'os.system', 'os.exec',
                 'os.posix_spawn', 'os.startfile'):
        raise PermissionError(event)


def scan(folder, count, first):
    # Replies go to the real standard output. Whatever the libraries print goes nowhere.
    replies = os.fdopen(os.dup(1), 'w', encoding='ascii')
    os.dup2(2, 1)

    def reply(value):
        print(json.dumps(value), file=replies, flush=True)

    sys.addaudithook(local_only)
    from skill_scanner.core.analyzer_factory import build_analyzers
    from skill_scanner.core.models import Skill
    from skill_scanner.core.scan_policy import ScanPolicy, SeverityOverride
    from skill_scanner.core.scanner import SkillScanner
    relative = 'instruction_body_line_offset' not in getattr(Skill, '__dataclass_fields__', {})
    policy = ScanPolicy.from_preset(POLICY)
    policy.severity_overrides += [SeverityOverride(rule, 'MEDIUM', 'ordinary in skills') for rule in REMARKS]
    scanner = SkillScanner(analyzers=build_analyzers(policy, use_behavioral=True), policy=policy)
    reply({'ready': True})
    for number in range(first, count):
        root = Path(folder, str(number)).resolve()

        def name(path):  # some of its analyzers report the full path
            return path and Path(os.path.relpath(root / path, root)).as_posix()

        def line(finding):
            path = name(finding.file_path)
            # Its findings about the instructions name SKILL.md even when the skill has another description file.
            if not relative or not finding.line_number or not path or path.rpartition('/')[2].lower() != 'skill.md' \
                    or not (root / path).is_file():
                return finding.line_number
            text = (root / path).read_bytes().decode('utf-8', errors='replace')
            return physical(text, finding.line_number, finding.snippet, True)

        try:
            result = scanner.scan_skill(root, lenient=True)
        except Exception as error:
            reply({'error': type(error).__name__})
            continue
        reply({'hits': [[serious(f), f.rule_id, f.category.value, name(f.file_path), line(f)]
                        for f in result.findings if f.severity.value in ('MEDIUM', 'HIGH', 'CRITICAL')]})


if __name__ == '__main__':
    if sys.argv[1] == 'describe':
        describe(sys.argv[2])
    else:
        scan(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
