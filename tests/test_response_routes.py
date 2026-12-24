"""The plugin's web routes check the caller with core's auth service.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import glob
import os
from unittest.mock import AsyncMock, MagicMock

import aiohttp_jinja2
import jinja2
import pytest
import yaml
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.objects.c_adversary import Adversary
from app.service.app_svc import AppService
from app.service.auth_svc import AuthService
from app.service.data_svc import DataService
from app.service.file_svc import FileSvc
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response import hook
from plugins.response.app.response_svc import ResponseService

CALDERA_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
API_KEYS = dict(red='ADMIN123', blue='BLUEADMIN123')  # as set in conf/default.yml
ROUTES = [
    ('GET', '/plugin/responder/gui'),
    ('POST', '/plugin/responder/update'),
    ('GET', '/plugin/responder/adversaries'),
    ('GET', '/plugin/responder/abilities'),
]


@pytest.fixture
def isolated_registry(monkeypatch):
    """Give the test its own copy of the shared configuration and service registry."""
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(BaseWorld._app_configuration))
    monkeypatch.setattr(BaseService, '_services', dict(BaseService._services))


@pytest.fixture
async def responder_client(monkeypatch, isolated_registry):
    monkeypatch.chdir(CALDERA_ROOT)
    # update_responder saves the chosen adversary to conf/response.yml; leave the file as it is
    monkeypatch.setattr(ResponseService, '_save_configurations', AsyncMock())
    for name in ('default', 'payloads', 'agents'):
        with open(os.path.join('conf', '%s.yml' % name)) as f:
            BaseWorld.apply_config('main' if name == 'default' else name, yaml.safe_load(f),
                                   apply_hash=(name == 'default'))

    app_svc = AppService(web.Application())
    data_svc = DataService()
    file_svc = FileSvc()
    monkeypatch.setattr(file_svc, '_save', MagicMock())  # keep the session key in memory
    auth_svc = AuthService()
    services = app_svc.get_services()
    await auth_svc.apply(app_svc.application, auth_svc.get_config('users'))
    await auth_svc.set_login_handlers(services)
    aiohttp_jinja2.setup(app_svc.application,
                         loader=jinja2.FileSystemLoader([os.path.join('plugins', 'response', 'templates')]))

    await hook.enable(services)
    for filename in glob.glob(os.path.join('plugins', 'response', 'data', 'adversaries', '*.yml')):
        await data_svc.load_yaml_file(Adversary, filename, BaseWorld.Access.BLUE)

    client = TestClient(TestServer(app_svc.application))
    await client.start_server()
    yield client
    await client.close()


async def _call(client, method, path, headers):
    kwargs = dict(headers=headers, allow_redirects=False)
    if method == 'POST':
        kwargs['json'] = dict(adversary_id=BaseWorld.get_config(prop='adversary', name='response'))
    return await client.request(method, path, **kwargs)


def test_service_holds_the_auth_service(isolated_registry):
    services = dict(auth_svc=MagicMock(), data_svc=MagicMock(), rest_svc=MagicMock())
    assert ResponseService(services).auth_svc is services['auth_svc']


@pytest.mark.parametrize('team', sorted(API_KEYS))
@pytest.mark.parametrize('method,path', ROUTES)
async def test_route_serves_a_caller_with_an_api_key(responder_client, method, path, team):
    resp = await _call(responder_client, method, path, headers=dict(KEY=API_KEYS[team]))
    assert resp.status == 200


@pytest.mark.parametrize('method,path', ROUTES)
async def test_route_sends_a_caller_without_credentials_to_login(responder_client, method, path):
    resp = await _call(responder_client, method, path, headers=dict())
    assert resp.status == 302
    assert resp.headers['Location'] == '/login'
    ResponseService._save_configurations.assert_not_called()


async def test_each_shipped_adversary_can_be_chosen(responder_client):
    adversaries = await BaseService.get_service('data_svc').locate('adversaries')
    assert len(adversaries) >= 4
    for adversary in adversaries:
        resp = await responder_client.post('/plugin/responder/update', json=dict(adversary_id=adversary.adversary_id), headers=dict(KEY=API_KEYS['blue']))
        assert resp.status == 200
        resp = await _call(responder_client, 'GET', '/plugin/responder/adversaries', headers=dict(KEY=API_KEYS['blue']))
        assert (await resp.json())['auto_response'] == adversary.adversary_id
    assert ResponseService._save_configurations.call_count == len(adversaries)


@pytest.mark.parametrize('value', ['unknown', '', None, 7, [], {}])
async def test_a_refused_change_changes_nothing(responder_client, value):
    """Every route of the plugin that changes something, whatever it is: after a refusal all settings are as before."""
    routes = [(route.method, route.resource.canonical) for route in responder_client.app.router.routes()
              if isinstance(getattr(route.handler, '__self__', None), ResponseService) and route.method not in ('GET', 'HEAD')]
    assert routes
    before, statuses = copy.deepcopy(BaseWorld._app_configuration), {}
    for method, path in routes:
        resp = await responder_client.request(method, path, json=dict(adversary_id=value), headers=dict(KEY=API_KEYS['blue']))
        assert resp.status >= 400
        assert BaseWorld._app_configuration == before
        statuses[path] = resp.status
    assert statuses['/plugin/responder/update'] == 404
    ResponseService._save_configurations.assert_not_called()
    resp = await _call(responder_client, 'GET', '/plugin/responder/adversaries', headers=dict(KEY=API_KEYS['blue']))
    assert resp.status == 200
