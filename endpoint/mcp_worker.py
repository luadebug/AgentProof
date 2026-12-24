"""Runs the rules of the Cisco AI Defense MCP scanner. Started by mcp_scan.py in the scanner's own pixi environment.

Only its local YARA rules, on text: no server is started, no model and no online service is asked.
"""
import asyncio
import json
from pathlib import Path
import sys
import types

REFUSED = ('subprocess.Popen', '_winapi.CreateProcess', 'socket.connect', 'socket.getaddrinfo', 'socket.sendto',
           'os.system', 'os.exec', 'os.posix_spawn', 'os.startfile')


def local_only(event, args):
    if event in REFUSED:
        raise PermissionError(event)


async def rules(analyzer, tool):
    found = []
    for kind, text in (('description', tool.get('description', '')),
                       ('parameters', json.dumps(tool.get('parameters', {}), ensure_ascii=False))):
        if text:
            for hit in await analyzer.analyze(text, {'tool_name': tool['name'], 'content_type': kind}):
                rule = hit.details['raw_response']['rule']
                if hit.severity in ('HIGH', 'CRITICAL') and rule not in found:
                    found.append(rule)
    return found


async def scan(tools):
    # The scanner loads its client of online models even for the local rules. Without it a check takes half the time.
    sys.modules['litellm'] = types.SimpleNamespace(acompletion=None)
    from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer
    analyzer = YaraAnalyzer()
    found = []
    for tool in tools:
        try:
            found.append(await rules(analyzer, tool))
        except Exception:
            found.append(None)
    return found


if __name__ == '__main__':
    definitions = json.loads(Path(sys.argv[1]).read_bytes())
    # Windows opens a local socket pair for the event loop.
    with asyncio.Runner() as runner:
        runner.get_loop()
        sys.addaudithook(local_only)
        verdicts = runner.run(scan(definitions))
    output = Path(sys.argv[2])
    output.with_name('new').write_text(json.dumps(verdicts), encoding='ascii')
    output.with_name('new').replace(output)
