"""Runs the Cisco AI Defense skill scanner. Started by skill_scan.py in the scanner's own pixi environment.

Only its local rules: pattern and YARA signatures and data-flow analysis of the scripts. No model, no online service.
"""
from importlib.metadata import version
import json
import os
from pathlib import Path
import sys
import threading

POLICY = 'balanced'


def describe(output):
    """What skill_scan.py needs to know, written by the build."""
    settings = {'python': sys.executable, 'version': f"{version('cisco-ai-skill-scanner')}/{version('yara-x')}/{POLICY}"}
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(json.dumps(settings), encoding='utf-8')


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
    from skill_scanner.core.scan_policy import ScanPolicy
    from skill_scanner.core.scanner import SkillScanner
    policy = ScanPolicy.from_preset(POLICY)
    scanner = SkillScanner(analyzers=build_analyzers(policy, use_behavioral=True), policy=policy)
    reply({'ready': True})
    for number in range(first, count):
        root = Path(folder, str(number)).resolve()

        def name(path):  # some of its analyzers report the full path
            return path and Path(os.path.relpath(root / path, root)).as_posix()

        try:
            result = scanner.scan_skill(root, lenient=True)
        except Exception as error:
            reply({'error': type(error).__name__})
            continue
        # From HIGH on the scanner itself calls a skill unsafe. MEDIUM is a remark, the rest is about style.
        reply({'hits': [[f.severity.value != 'MEDIUM', f.rule_id, f.category.value, name(f.file_path), f.line_number]
                        for f in result.findings if f.severity.value in ('MEDIUM', 'HIGH', 'CRITICAL')]})


if __name__ == '__main__':
    if sys.argv[1] == 'describe':
        describe(sys.argv[2])
    else:
        scan(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
