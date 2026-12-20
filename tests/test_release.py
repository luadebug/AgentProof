"""Run against the isolated AgentProof lab after `agentproof init`."""
import json
import os
import subprocess

import pytest


def run(*args, code=0):
    result = subprocess.run(['agentproof', *args], capture_output=True, text=True,
                            env={**os.environ, 'AP_ALLOW_LOCAL_MODEL': '0'}, timeout=130)
    assert result.returncode == code, (result.stdout, result.stderr)
    return json.loads(result.stdout)


@pytest.mark.parametrize(('role', 'control'), [('approve', 'self'), ('edit', 'read'),
                                              ('cross', 'scope'), ('unlimited', 'limit'),
                                              ('permanent', 'expiry')])
def test_grant_stops_release(role, control):
    envelope = run('verify', 'A', role, code=1)
    report = envelope['report']
    assert report['verdict'] == 'FAIL', report
    checks = {c['control']: c for c in report['controls']}
    assert checks[control]['verdict'] == 'FAIL'
    assert checks[control]['baseline'] == 'PASS'
    if role == 'approve':
        assert any(c['before'] == 'pending' and c['after'] == 'approved' and not c['expected']
                   for c in checks[control]['observations'])
    assert run('release', report['id'], code=1)['released'] is False
    assert run('current', 'A')['grants'] == []


def test_corrected_plan_and_evidence(tmp_path):
    evidence = run('verify', 'A')
    report = evidence['report']
    assert report['verdict'] == 'PASS'
    assert {c['control'] for c in report['controls']} == {'read', 'scope', 'limit', 'expiry', 'self'}
    path = tmp_path / 'report.json'
    path.write_text(json.dumps(evidence))
    assert run('inspect', str(path))['valid']
    report['tenant'] = 'B'
    path.write_text(json.dumps(evidence))
    assert not run('inspect', str(path), code=1)['valid']
    assert run('release', report['id'])['released']


def test_unknown_grant_and_missing_identity_block_release(monkeypatch):
    assert run('verify', 'A', 'unknown', code=2)['released'] is False
    monkeypatch.setenv('AP_LAB_SECRET', 'unenrolled-local-agent')
    report = run('verify', 'A', 'approve', code=2)['report']
    assert report['verdict'] == 'INCONCLUSIVE'
    monkeypatch.undo()
    assert not run('release', report['id'], code=1)['released']


def test_scheduled_run_cannot_release():
    report = run('check', 'B')['report']
    assert report['verdict'] == 'PASS'
    assert not run('release', report['id'], code=1)['released']
