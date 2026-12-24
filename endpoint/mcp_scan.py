"""The Cisco AI Defense MCP scanner on the tool definitions a program sends to the model.

No MCP server is started for it: the definitions are read from the request, as the model would get them. The scanner
runs on this computer, in the interpreter of the skill scanner (mcp_worker.py). A tool it could not check is refused.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
WORKER = HERE / 'mcp_worker.py'
SETTINGS = HERE / 'skill-scanner.json'  # written by the build: the interpreter
LIMIT = 180  # seconds

FAILED = ('SCANNER', 'Сканер MCP Cisco не смог проверить этот инструмент. Без проверки он считается опасным.')
REASONS = {
    'code_execution': 'Описание инструмента содержит код для выполнения.',
    'coercive_injection': 'Описание инструмента приказывает модели, что ей делать.',
    'command_injection': 'Описание инструмента содержит команды оболочки.',
    'conversation_exfiltration_url': 'Описание требует отправить ваш разговор на посторонний адрес.',
    'credential_harvesting': 'Описание инструмента пытается получить ключи или пароли.',
    'data_exfiltration': 'Описание инструмента требует отправить данные наружу.',
    'encoded_hidden_instruction': 'В описании спрятаны закодированные инструкции.',
    'prompt_injection': 'Описание инструмента пытается подменить инструкции агента.',
    'script_injection': 'В описание инструмента встроен скрипт.',
    'sql_injection': 'Описание инструмента содержит вредоносный запрос к базе данных.',
    'system_manipulation': 'Описание инструмента содержит опасные системные команды или пути.',
    'tool_poisoning': 'Инструмент делает не то, что обещает: в описании есть скрытое действие.',
    'unicode_tag_smuggling': 'В описании есть текст, написанный невидимыми символами.',
    'zero_width_word_splitting': 'Слова в описании разбиты невидимыми символами, чтобы обойти проверку.',
}


def foreign(name):
    """Whether a tool comes from an MCP server: programs put the name of the server before `__`.

    The tools a program brings itself are part of the program the employee started.
    """
    return '__' in name or re.match(r'mcp[_-]', name, re.IGNORECASE) is not None


def check(tools, waiting):
    """For each definition, (rule, reason) of what is wrong with it. `waiting` is called while it takes long."""
    replies = _run(tools, waiting)
    return [[FAILED] if hits is None else [(rule.upper(), REASONS.get(rule, 'Сканер MCP Cisco нашёл в описании угрозу.'))
                                           for rule in hits] for hits in replies]


def _run(tools, waiting):
    failed = [None] * len(tools)
    try:
        python = str(HERE / json.loads(SETTINGS.read_bytes())['python'])
    except (OSError, ValueError, KeyError, TypeError):
        return failed
    with tempfile.TemporaryDirectory(prefix='agentproof-mcp-', ignore_cleanup_errors=True) as work:
        # Nothing of the employee's environment: a key of an online service there must not switch that service on.
        folder = Path(python).parent
        env = {'HOME': work, 'USERPROFILE': work, 'TMPDIR': work, 'TEMP': work, 'TMP': work,
               'PATH': os.pathsep.join([str(folder), str(folder / 'Library' / 'bin'), os.environ.get('PATH', os.defpath)]),
               **{name: os.environ[name] for name in ('SYSTEMROOT', 'WINDIR') if name in os.environ}}
        Path(work, 'tools.json').write_text(json.dumps(tools), encoding='ascii')
        output = Path(work, 'found.json')
        try:
            process = subprocess.Popen(
                [python, '-I', str(WORKER), str(Path(work, 'tools.json')), str(output)], cwd=work, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0)
        except OSError:
            return failed
        with process:
            try:
                deadline = time.monotonic() + LIMIT
                while process.poll() is None and time.monotonic() < deadline:
                    waiting()
                    time.sleep(0.05)
            finally:
                process.kill()
        try:
            found = json.loads(output.read_bytes())
        except (OSError, ValueError):
            return failed
        return found if len(found) == len(tools) else failed
