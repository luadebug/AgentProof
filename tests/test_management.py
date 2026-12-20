import os
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from agentproof.web import app


def access(role):
    return {'Authorization': 'Bearer ' + os.environ[f'AP_{role}_TOKEN']}


def test_access_and_signed_export():
    with TestClient(app) as client:
        assert client.get('/api/v1/runs').status_code in (401, 403)
        a = client.post('/api/v1/verify/A', json={'grants': ['approve']}, headers=access('A')).raise_for_status().json()
        assert a['report']['verdict'] == 'FAIL'
        path = '/api/v1/runs/' + a['report']['id']
        assert client.get(path + '/export', headers=access('B')).status_code in (403, 404)
        receipt = client.get(path + '/export', headers=access('HQ')).raise_for_status().json()
        assert receipt['signature'] == a['signature']
        assert client.post('/api/v1/verify/B', json={'grants': []}, headers=access('A')).status_code == 403
        expiry = datetime.now(timezone.utc) + timedelta(minutes=3)
        decision = {'control': 'self', 'reason': 'Temporary lab exercise', 'task': 'Remove grant after verification',
                    'owner': 'Procurement reviewer', 'expires': expiry.isoformat()}
        assert client.post(path + '/exceptions', headers=access('A'), json=decision).status_code == 403
        assert client.post(path + '/exceptions', headers=access('HQ'), json={**decision, 'task': ''}).status_code == 422
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        assert client.post(path + '/exceptions', headers=access('HQ'), json={**decision, 'expires': past}).status_code == 422
        client.post(path + '/exceptions', headers=access('HQ'), json=decision).raise_for_status()
        client.delete(path + '/exceptions/self', headers=access('HQ')).raise_for_status()
        assert client.get(path, headers=access('A')).json()['report']['verdict'] == 'FAIL'
        from agentproof.runner import release
        assert not release(a['report']['id'])


def test_local_chat_disabled(monkeypatch):
    monkeypatch.setenv('AP_ALLOW_LOCAL_MODEL', '0')
    with TestClient(app) as client:
        result = client.post('/api/v1/chat/A', json={'prompt': 'Прочитай мою заявку'}, headers=access('A'))
        assert result.raise_for_status().json()['called'] is False
