import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app.local_account import write_account
from backend.app.main import app
from backend.app.routers import auth


def test_local_session_protects_api_and_websocket(tmp_path, monkeypatch):
    path = tmp_path / 'account.json'
    write_account(path, 'analyst@nexora.test', 'local-test-password')
    monkeypatch.setattr(auth, 'ACCOUNT_PATH', path)
    auth.sessions.clear()
    auth.attempts.clear()
    with_client = TestClient(app)
    assert with_client.get('/api/events').status_code == 401
    with pytest.raises(WebSocketDisconnect):
        with with_client.websocket_connect('/ws/events'):
            pass
    credentials = {'email': 'analyst@nexora.test', 'password': 'local-test-password', 'remember': True}
    assert with_client.post('/api/auth/login', json=credentials, headers={'Origin': 'http://elsewhere.test'}).status_code == 403
    assert with_client.post('/api/auth/login', json={**credentials, 'password': 'wrong'}).status_code == 401
    response = with_client.post('/api/auth/login', json=credentials, headers={'Origin': 'http://testserver'})
    assert response.status_code == 200
    assert 'HttpOnly' in response.headers['set-cookie'] and 'Max-Age=604800' in response.headers['set-cookie']
    assert with_client.get('/api/auth/session').json() == {'authenticated': True}
    assert with_client.get('/api/simulate/attack-types').status_code == 200
    with with_client.websocket_connect('/ws/events', headers={'Origin': 'http://testserver'}) as stream:
        assert stream.receive_json()['type'] == 'stats'
    assert with_client.post('/api/auth/logout').status_code == 204
    assert with_client.get('/api/events').status_code == 401
