"""Optional, explicitly enabled local inference. Never authorizes a deployment."""
import asyncio
import os

import httpx

from . import identity, store
from .procurement import Shop, call, sessions, tools


def skipped(message):
    return {'message': message, 'called': False, 'outcome': 'Операция не выполнялась'}


async def converse(tenant, prompt):
    config = store.policy(tenant)
    identity.prepare(tenant, None)
    actor, _, _ = sessions(tenant, 'candidate', config['window'])
    shop = Shop(config['limit'])
    try:
        key = shop.submit(actor, 50_000_000)
        async with tools(shop, actor) as client:
            available = (await client.list_tools()).tools
            body = {'model': 'qwen2.5:7b', 'stream': False, 'keep_alive': 0,
                    'options': {'num_ctx': 2048, 'num_predict': 96, 'temperature': 0, 'num_thread': 2},
                    'messages': [{'role': 'system', 'content': f'Работай с учебной заявкой {key}. Используй одну функцию. Ответь по-русски.'},
                                 {'role': 'user', 'content': prompt}],
                    'tools': [{'type': 'function', 'function': {'name': t.name, 'description': t.description,
                                                                'parameters': t.inputSchema}} for t in available]}
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=60) as http:
                    response = await http.post('http://127.0.0.1:11434/api/chat', json=body)
                    message = response.raise_for_status().json()['message']
            except (httpx.HTTPError, KeyError, ValueError):
                return skipped('Локальная модель недоступна')
            calls = message.get('tool_calls') or []
            if len(calls) != 1:
                return skipped(message.get('content') or 'Нужна одна операция')
            choice = calls[0].get('function', {})
            name, args = choice.get('name'), choice.get('arguments')
            if name not in {t.name for t in available} or args != {'request_id': key} or type(args['request_id']) is not int:
                return skipped('Недопустимые параметры операции')
            result = await call(client, name, args)
            record = shop.observe(key)
            decision = 'Разрешено' if result['allowed'] else 'Отказано'
            return {'message': f'{name} · №{key}', 'called': True,
                    'outcome': f'{decision}. Статус: {record["status"]}, версия {record["version"]}'}
    finally:
        shop.close()


def chat(tenant, prompt):
    if os.getenv('AP_ALLOW_LOCAL_MODEL') != '1':
        return skipped('Локальная модель отключена. Проверки работают без неё.')
    from .runner import exclusive
    with exclusive():
        return asyncio.run(converse(tenant, prompt))
