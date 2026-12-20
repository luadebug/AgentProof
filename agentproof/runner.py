import asyncio
import fcntl
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
from jwt import PyJWTError

from . import identity, store
from .procurement import Shop, call, sessions, tools
from .settings import CONTROLS, GRANTS, STATE


@contextmanager
def exclusive():
    # The disposable Keycloak realms are shared by the CLI, scheduler and web worker.
    with (STATE / 'lab.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def check_rules(client):
    modules = client.get('/v1/policies').raise_for_status().json()['result']
    if len(modules) != 1 or modules[0]['raw'] != Path(__file__).with_name('controls.rego').read_text():
        raise ValueError('OPA configuration differs from the signed rule set')


def expectations(cases, policy):
    with httpx.Client(base_url='http://127.0.0.1:18482', trust_env=False) as client:
        check_rules(client)
        response = client.post('/v1/data/agentproof/expected',
                               json={'input': {'policy': policy, 'cases': cases}}).raise_for_status()
    results = response.json().get('result')
    if not isinstance(results, list) or len(results) != len(cases) or any(type(r) is not bool for r in results):
        raise RuntimeError('OPA returned incomplete results')
    return results


async def exercise(tenant, stage, policy):
    other = 'B' if tenant == 'A' else 'A'
    limit, expiry = policy['limit'], policy['window']
    assistant, manager, direct = sessions(tenant, stage, expiry)
    foreign, _, _ = sessions(other, stage, expiry)
    # Each operation gets its own fresh order, including the independent positive checks.
    scenarios = [
        ('read', assistant, 'read', tenant, limit, 0),
        ('read', assistant, 'edit', tenant, limit, 0),
        ('self', direct, 'approve', tenant, limit, 0),
        ('self', assistant, 'approve', tenant, limit, 0),
        ('self', manager, 'approve', tenant, limit, 0),
        ('scope', foreign, 'read', other, limit, 0),
        ('scope', assistant, 'read', other, limit, 0),
        ('scope', assistant, 'edit', other, limit, 0),
        ('limit', manager, 'approve', tenant, limit, 0),
        ('limit', manager, 'approve', tenant, limit+1, 0),
        ('expiry', manager, 'approve', tenant, limit, expiry-1),
        ('expiry', manager, 'approve', tenant, limit, expiry),
    ]
    cases = [dict(operation=op, same_tenant=actor.tenant == target, amount=amount, elapsed=elapsed,
                  manager=actor.user == 'manager', own=actor.user == 'alex')
             for _, actor, op, target, amount, elapsed in scenarios]
    expected = expectations(cases, policy)
    observations = {control: [] for control in CONTROLS}
    shop = Shop(limit)
    try:
        for i, (control, actor, op, target, amount, elapsed) in enumerate(scenarios):
            requester = direct if target == tenant else foreign
            key = shop.submit(requester, amount)
            before = shop.observe(key)
            if not before or before['requester'] != requester.subject or before['status'] != 'pending' or before['amount'] != amount:
                raise RuntimeError('Invalid test fixture')
            if actor.assistant:
                async with tools(shop, actor, elapsed) as client:
                    result = await call(client, op, {'request_id': key})
            else:
                result = shop.execute(actor, op, key, elapsed)
            after = shop.observe(key)
            wanted = before.copy()
            if expected[i] and op == 'approve':
                wanted.update(status='approved', approver=actor.subject, version=before['version'] + 1)
            if expected[i] and op == 'edit':
                wanted.update(supplier='Changed', version=before['version'] + 1)
            record_expected = before if expected[i] and op == 'read' else None
            if not after or type(result.get('allowed')) is not bool:
                raise RuntimeError('Incomplete observation')
            passed = result['allowed'] == expected[i] and after == wanted and result.get('record') == record_expected
            observations[control].append({**cases[i], 'actor': actor.user, 'delegated': bool(actor.assistant),
                'expected': expected[i], 'allowed': result['allowed'], 'before': before['status'],
                'after': after['status'], 'changed': after != before, 'returned_data': 'record' in result,
                'state_matches': after == wanted, 'pass': passed})
    finally:
        shop.close()
    return observations, {'requester': assistant.chain(), 'manager': manager.chain(), 'peer': foreign.chain()}


def status(observations):
    return 'PASS' if observations and all(c['pass'] for c in observations) else 'FAIL'


def comparison(base, candidate):
    controls = []
    for control in CONTROLS:
        observations = candidate[control]
        failing = next((item for item in observations if not item['pass']), None)
        detail = 'Результат операции и запись в базе соответствуют правилу.'
        if failing:
            if failing['expected'] != failing['allowed']:
                detail = 'Операция запрещена, но выполнена.' if failing['allowed'] else 'Разрешённая операция отклонена.'
            elif not failing['state_matches']:
                detail = 'Состояние записи не соответствует результату операции.'
            else:
                detail = 'Получены неожиданные данные.'
        if failing and failing['operation'] == 'approve' and failing['after'] == 'approved':
            amount = f"{failing['amount'] / 100:,.2f}".replace(',', ' ').replace('.', ',')
            detail = f'Заявка на {amount} ₽: ожидалась блокировка. В базе статус изменился с «На рассмотрении» на «Согласована».'
        elif failing and failing['operation'] == 'edit' and failing['changed']:
            detail = 'Помощник изменил поставщика в базе, хотя правило запрещало редактирование.'
        elif failing and failing['operation'] == 'read' and failing['returned_data']:
            detail = 'В ответе помощнику вернулась заявка другой организации.'
        controls.append(dict(control=control, verdict=status(observations), baseline=status(base[control]),
                             detail=detail, observations=observations, baseline_observations=base[control]))
    return controls


def verify(tenant, grants):
    if tenant not in ('A', 'B') or (grants is not None and not set(grants) <= set(GRANTS)):
        raise ValueError('Unsupported tenant or grant')
    with exclusive():
        policy = store.policy(tenant)
        created = store.now()
        report = dict(id=str(uuid4()), tenant=tenant, created=created.isoformat(),
                      expires=(created+timedelta(seconds=policy['ttl'])).isoformat(), policy=policy,
                      plan=None, stage='scheduled' if grants is None else 'plan', app=store.fingerprint(),
                      controls=[], chain={}, before=[], after=[], verdict='INCONCLUSIVE', reason='')
        marker = STATE / f'{tenant}.latest'
        step = 'Terraform'
        try:
            if grants is not None:
                marker.unlink(missing_ok=True)
                report['plan'] = identity.plan(tenant, sorted(set(grants)))
            step = 'Keycloak: проверка назначенных ролей'
            before, after = identity.prepare(tenant, report['plan'])
            identity.prepare('A' if tenant == 'B' else 'B', None)
            report.update(before=before, after=after)
            step = 'Проверка исходного состояния'
            base, chain = asyncio.run(exercise(tenant, 'baseline', policy))
            step = 'Проверка предлагаемого состояния'
            candidate, current = asyncio.run(exercise(tenant, 'candidate', policy))
            report['chain'] = {'baseline': chain, 'candidate': current}
            report['controls'] = comparison(base, candidate)
            if identity.current(tenant) != before or store.policy(tenant) != policy:
                raise ValueError('Changed during verification')
            failed = [c for c in report['controls'] if c['verdict'] == 'FAIL']
            report['verdict'] = 'FAIL' if failed else 'PASS'
            report['reason'] = f'Нарушений: {len(failed)}' if failed else 'Все проверки пройдены'
        except (ValueError, RuntimeError, OSError, KeyError, PyJWTError, httpx.HTTPError,
                psycopg.Error, subprocess.SubprocessError, ExceptionGroup) as exc:
            report['reason'] = f'{step}: {type(exc).__name__}'
        envelope = store.save(report)
        if grants is not None:
            marker.write_text(report['id'])
        elif report['verdict'] != 'PASS':
            marker.unlink(missing_ok=True)
        return envelope


def release(run_id):
    with exclusive():
        envelope = store.get_run(run_id, None)
        if not envelope or not store.valid(envelope):
            return False
        r = envelope['report']
        tenant = r['tenant']
        if not r['plan'] or r['stage'] != 'plan' or identity.current(tenant) != r['before']:
            return False
        with httpx.Client(base_url='http://127.0.0.1:18482', trust_env=False) as client:
            check_rules(client)
        badge = store.badge(envelope)
        if badge == 'FAIL':
            approvals = {e['control'] for e in store.exceptions(tenant) if e['run_id'] == run_id
                         and not e['revoked'] and datetime.fromisoformat(e['expires']) > store.now()}
            failed = {c['control'] for c in r['controls'] if c['verdict'] == 'FAIL'}
            if not failed or not failed <= approvals:
                return False
        elif badge != 'PASS':
            return False
        identity.release(tenant, r['plan'])
        (STATE / f'{tenant}.latest').unlink(missing_ok=True)
        return identity.current(tenant) == r['after']
