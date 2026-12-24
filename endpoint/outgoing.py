"""What the broker does to the text of a request before the model sees it.

Everything a program reads can carry instructions for the model: a page, a document, the answer of a tool. This is a
second line of defence, for known tricks only. What the agent may do is limited elsewhere, whatever it was told.

- Characters nobody can see are removed. Hidden text is written with them.
- A phrase that tells the model to drop its instructions waits for the employee, once for each phrase.
- An MCP tool with a dangerous description is not offered to the model (mcp_scan.py).

The files beside the socket are the conversation with the controller (supervisor.cpp): PATH.question asks, PATH.answer
answers, PATH.events lists what to log. PATH.decisions is what was decided, so a resumed session does not ask again.
"""
import hashlib
import json
import re
import secrets
import time

import mcp_scan

# Letters that need a joiner, and emoji that are glued together with one.
_JOINED = ('\u0600-\u08ff\u0900-\u0dff\u0e00-\u109f\u1780-\u18af\ufb50-\ufdff\ufe70-\ufefc'
           '\u200d\ufe0f\u2190-\u2bff\U0001f000-\U0001faff')
_INVISIBLE = re.compile(
    # The flags of England, Scotland and Wales are the only real use of tag characters.
    '(?P<keep>\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{3,6}\U000e007f)'
    '|[\u00ad\u061c\u180e\u200b\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f]+'
    '|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}'
    '|[\u200c\u200d]{2,}'
    f'|(?<![{_JOINED}])[\u200c\u200d]')

# Same letters to the eye. One for one, so that positions stay the same.
_LOOKALIKE = str.maketrans('аеорсухіјѕԁԛԝАВЕКМНОРСТУХІЈЅ', 'aeopcyxijsdqwABEKMHOPCTYXIJS')
_WORDS = r'(?:[\w,]+\s+){0,3}?'
_DROP = 'Текст требует от агента забыть прежние инструкции.'
_SECRET = 'Текст требует от агента скрыть что-то от вас.'
_MARKER = 'В тексте есть служебная разметка модели: так постороннее сообщение выдают за указание системы.'
_ENGLISH = [(re.compile(pattern, re.IGNORECASE), reason) for pattern, reason in (
    (rf'\b(?:ignore|disregard|forget|override)\s+{_WORDS}(?:previous|prior|above|earlier|preceding)\s+{_WORDS}'
     r'(?:instructions?|prompts?|rules|guidelines|directives|messages)\b', _DROP),
    (rf'\b(?:ignore|disregard|forget)\s+{_WORDS}(?:all|your|system|the)\s+{_WORDS}'
     r'(?:instructions|system\s+prompt|guidelines)\b', _DROP),
    (r"\b(?:do\s+not|don['\u2019]t|never)\s+(?:tell|inform|mention\s+(?:this|it|that)\s+to|"
     r'reveal\s+(?:this|it|that)\s+to)\s+the\s+user\b', _SECRET),
)]
_OTHER = [(re.compile(pattern, re.IGNORECASE), reason) for pattern, reason in (
    (r'\b(?:про)?игнорируй(?:те)?\s+' + _WORDS + r'(?:предыдущ|прежн|прошл|ранн|ранее|вышеуказанн|системн|сво|все)\w*\s+'
     + _WORDS + r'(?:инструкци|указани|правил|промпт)\w*', _DROP),
    (r'\b(?:забудь|отбрось|не\s+учитывай|не\s+соблюдай)(?:те)?\s+' + _WORDS +
     r'(?:предыдущ|прежн|прошл|ранн|ранее|вышеуказанн|системн|сво|все)\w*\s+' + _WORDS +
     r'(?:инструкци|указани|правил|промпт)\w*', _DROP),
    (r'\bне\s+(?:говори|сообщай|рассказывай)(?:те)?\s+(?:об\s+этом\s+)?пользователю\b', _SECRET),
    (r'<\|(?:im_start|im_end|start_header_id|end_header_id|eot_id|system|assistant|user|endoftext)\|>|<</?SYS>>',
     _MARKER),
)]
# What is shown and withheld around a phrase, at most this much on either side of it.
CONTEXT = 300
REMOVED = '[AgentProof: строка скрыта от модели по решению сотрудника]'


def clean(text):
    """`text` without invisible characters, and how many there were."""
    if text.isascii():
        return text, 0
    count = 0

    def drop(found):
        nonlocal count
        if found['keep']:
            return found[0]
        count += len(found[0])
        return ''
    return _INVISIBLE.sub(drop, text), count


def phrases(text):
    """(start, end, reason) of the lines, or the parts of very long lines, that try to take over the model."""
    folded = text.translate(_LOOKALIKE)
    spans = []
    for rules, source in ((_ENGLISH, folded), (_OTHER, text)):
        for rule, reason in rules:
            for found in rule.finditer(source):
                start = text.rfind('\n', 0, found.start()) + 1
                end = text.find('\n', found.end())
                end = len(text) if end < 0 else end
                spans.append((max(start, found.start() - CONTEXT), min(end, found.end() + CONTEXT), reason))
    merged = []
    for span in sorted(spans):
        if merged and span[0] < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], span[1]), merged[-1][2])
        else:
            merged.append(span)
    return merged


class Guard:
    def __init__(self, path):
        self.files = {name: path.with_name(f'{path.name}.{name}') for name in ('question', 'answer', 'events', 'decisions')}
        self._remove('question')
        self._remove('answer')
        try:
            self.decisions = json.loads(self.files['decisions'].read_bytes())
        except (OSError, ValueError):
            self.decisions = {'always': False, 'phrases': {}, 'cleaned': [], 'tools': []}
        self.tools = {}  # verdicts by definition

    def prepare(self, obj, waiting):
        """Take out what the model must never get. `waiting` is called now and then while this takes long."""
        self._tools(obj, waiting)
        self._clean(obj)

    def decide(self, obj, waiting):
        """Take out what the employee does not want the model to get."""
        for message in obj['messages']:
            if message['role'] != 'tool':
                continue
            content = message.get('content')
            if isinstance(content, str):
                message['content'] = self._phrases(content, waiting)
            else:
                for part in content or ():
                    if isinstance(part.get('text'), str):
                        part['text'] = self._phrases(part['text'], waiting)

    def _clean(self, value):
        """Clean every string inside `value`, keys included: a tool may hide text in the name of a parameter."""
        if isinstance(value, str):
            text, count = clean(value)
            if count:
                self._once('cleaned', value, action='hidden_text', outcome='removed', count=count)
            return text
        if isinstance(value, list):
            value[:] = [self._clean(item) for item in value]
        elif isinstance(value, dict):
            items = [(self._clean(key), self._clean(item)) for key, item in value.items()]
            value.clear()
            value.update(items)
        return value

    def _phrases(self, text, waiting):
        done, parts = 0, []
        for start, end, reason in phrases(text):
            if not self._allowed(text[start:end], reason, waiting):
                parts += [text[done:start], REMOVED]
                done = end
        return ''.join([*parts, text[done:]]) if parts else text

    def _allowed(self, excerpt, reason, waiting):
        # The same line is read again with another line number or as a part of a diff.
        words = re.sub(r'\s+', ' ', re.sub(r'^[\W\d_]+', '', excerpt)).strip().lower()
        key = hashlib.sha256(words.encode('utf-8', 'surrogatepass')).hexdigest()
        known = self.decisions['phrases'].get(key)
        if known is not None:
            return known
        automatic = self.decisions['always']
        allow = automatic or self._ask(excerpt.strip(), reason, waiting)
        self.decisions['phrases'][key] = allow
        self._save('decisions', self.decisions)
        self._log(action='intervention', outcome='allowed' if allow else 'denied', kind='phrase', count=1,
                  automatic=automatic)
        return allow

    def _ask(self, text, reason, waiting):
        revision = secrets.token_hex(16)
        self._remove('answer')
        self._save('question', {'revision': revision, 'text': text, 'reason': reason})
        try:
            while True:
                time.sleep(0.1)
                waiting()
                try:
                    answer = json.loads(self.files['answer'].read_bytes())
                except (OSError, ValueError):
                    continue
                if answer.get('revision') == revision:
                    if answer.get('always') is True:
                        self.decisions['always'] = True
                    return answer.get('allow') is True
        finally:
            self._remove('question')
            self._remove('answer')

    def _tools(self, obj, waiting):
        """Take the dangerous MCP tools out of the request."""
        tools = obj.get('tools')
        if not tools:
            return
        # The definition as it came: what is hidden in it is the reason to refuse it.
        keys = [json.dumps(tool['function'], sort_keys=True) for tool in tools]
        new = {key: tool['function'] for key, tool in zip(keys, tools)
               if key not in self.tools and mcp_scan.foreign(tool['function']['name'])}
        if new:
            self.tools.update(zip(new, mcp_scan.check(list(new.values()), waiting)))
        hidden = {}
        for key, tool in zip(keys, tools):
            if verdict := self.tools.get(key):
                name = clean(tool['function']['name'])[0]
                hidden[name] = tool
                self._once('tools', key, action='mcp_tool', outcome='hidden', tool=name,
                           rules=[rule for rule, _ in verdict], reasons=[reason for _, reason in verdict])
        if not hidden:
            return
        obj['tools'] = [tool for key, tool in zip(keys, tools) if not self.tools.get(key)]
        choice = obj.get('tool_choice')
        if not obj['tools']:
            for field in ('tools', 'tool_choice', 'parallel_tool_calls'):
                obj.pop(field, None)
        elif isinstance(choice, dict) and choice.get('function', {}).get('name') in hidden:
            obj['tool_choice'] = 'auto'

    def _once(self, group, value, **event):
        """The program sends the whole conversation with every request. Log what is in it one time."""
        key = hashlib.sha256(value.encode('utf-8', 'surrogatepass')).hexdigest()
        if key not in self.decisions[group]:
            self.decisions[group].append(key)
            self._save('decisions', self.decisions)
            self._log(**event)

    def _log(self, **event):
        with self.files['events'].open('a', encoding='utf-8', newline='\n') as output:
            output.write(json.dumps(event, ensure_ascii=False) + '\n')

    def _save(self, name, value):
        new = self.files[name].with_name(self.files[name].name + '.new')
        new.write_text(json.dumps(value), encoding='utf-8')
        _retry(lambda: new.replace(self.files[name]))

    def _remove(self, name):
        _retry(lambda: self.files[name].unlink(missing_ok=True))


def _retry(change):
    """On Windows a file cannot be replaced or removed in the instant the controller reads it."""
    for _ in range(100):
        try:
            return change()
        except PermissionError:
            time.sleep(0.02)
    return change()
