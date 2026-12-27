"""The plugin's web routes, on core's own API: it checks the caller of each of them.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import glob
import json
import os
from unittest.mock import AsyncMock, MagicMock

import pytest
import yaml
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from app.api.v2 import make_app, request_size_middleware
from app.api.v2.security import pass_option_middleware
from app.objects.c_ability import Ability
from app.objects.c_adversary import Adversary
from app.objects.secondclass.c_executor import Executor
from app.objects.secondclass.c_link import Link
from app.service.app_svc import AppService
from app.service.auth_svc import AuthService
from app.service.contact_svc import ContactService
from app.service.data_svc import DataService
from app.service.event_svc import EventService
from app.service.file_svc import FileSvc
from app.service.knowledge_svc import KnowledgeService
from app.service.learning_svc import LearningService
from app.service.planning_svc import PlanningService
from app.service.rest_svc import RestService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response import hook
from plugins.response.app.c_processtree import ProcessTree
from plugins.response.app.response_svc import ResponseService

CALDERA_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
API_KEYS = dict(red='ADMIN123', blue='BLUEADMIN123')  # as set in conf/default.yml
UPDATE = '/api/v2/plugins/response/update'
ADVERSARIES = '/api/v2/plugins/response/adversaries'
PROCESSTREES = '/api/v2/plugins/response/processtrees'
ABILITIES = '/api/v2/plugins/response/abilities'
ROUTES = [
    ('POST', UPDATE),
    ('GET', ADVERSARIES),
    ('GET', ABILITIES),
    ('GET', PROCESSTREES),
]


@pytest.fixture
def isolated_registry(monkeypatch):
    """Give the test its own copy of the shared configuration and service registry."""
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(BaseWorld._app_configuration))
    monkeypatch.setattr(BaseService, '_services', {})


@pytest.fixture
async def responder_client(monkeypatch, isolated_registry):
    monkeypatch.chdir(CALDERA_ROOT)
    # update_responder saves the chosen adversary to conf/response.yml; leave the file as it is
    monkeypatch.setattr(ResponseService, '_save_configurations', AsyncMock())
    for name in ('default', 'payloads', 'agents'):
        with open(os.path.join('conf', '%s.yml' % name)) as f:
            BaseWorld.apply_config('main' if name == 'default' else name, yaml.safe_load(f),
                                   apply_hash=(name == 'default'))

    app_svc, plugin = AppService(web.Application(middlewares=[pass_option_middleware, request_size_middleware])), web.Application()
    data_svc = DataService()
    file_svc = FileSvc()
    monkeypatch.setattr(file_svc, '_save', MagicMock())  # keep the session key in memory
    auth_svc = AuthService()
    for service in (ContactService, EventService, KnowledgeService, LearningService, PlanningService, RestService):
        service()
    services = app_svc.get_services()
    await auth_svc.apply(app_svc.application, auth_svc.get_config('users'))
    await auth_svc.set_login_handlers(services)
    app_svc.register_subapp('/api/v2', make_app(services))

    await app_svc.run_plugin_hook(hook.enable, plugin)
    await app_svc.plugin_routes.swap('response', plugin)
    for filename in _data_files('adversaries'):
        await data_svc.load_yaml_file(Adversary, filename, BaseWorld.Access.BLUE)
    for filename in _data_files('abilities'):
        await data_svc.load_ability_file(filename, BaseWorld.Access.BLUE)

    client = TestClient(TestServer(app_svc.application))
    await client.start_server()
    yield client
    await client.close()


def _data_files(kind):
    return glob.glob(os.path.join('plugins', 'response', 'data', kind, '**', '*.yml'), recursive=True)


async def _call(client, method, path, headers):
    kwargs = dict(headers=headers, allow_redirects=False)
    if method == 'POST':
        kwargs['json'] = dict(adversary_id=BaseWorld.get_config(prop='adversary', name='response'))
    return await client.request(method, path, **kwargs)


def _find_routes():
    return {(route.method, route.resource.canonical) for route in BaseService.get_service('app_svc').plugin_routes if route.method != 'HEAD'}


def test_service_holds_the_auth_service(isolated_registry):
    services = dict(auth_svc=MagicMock(), data_svc=MagicMock(), rest_svc=MagicMock())
    assert ResponseService(services).auth_svc is services['auth_svc']


@pytest.mark.parametrize('team', sorted(API_KEYS))
@pytest.mark.parametrize('method,path', ROUTES)
async def test_route_serves_a_caller_with_an_api_key(responder_client, method, path, team):
    resp = await _call(responder_client, method, path, headers=dict(KEY=API_KEYS[team]))
    assert resp.status == 200


@pytest.mark.parametrize('method,path', ROUTES)
async def test_route_refuses_a_caller_without_credentials(responder_client, method, path):
    resp = await _call(responder_client, method, path, headers=dict())
    assert resp.status == 401
    ResponseService._save_configurations.assert_not_called()


async def test_these_are_all_routes_of_the_plugin(responder_client):
    assert _find_routes() == set(ROUTES)


async def test_each_shipped_adversary_can_be_chosen(responder_client):
    adversaries = await BaseService.get_service('data_svc').locate('adversaries')
    assert len(adversaries) >= 4
    for adversary in adversaries:
        resp = await responder_client.post(UPDATE, json=dict(adversary_id=adversary.adversary_id), headers=dict(KEY=API_KEYS['blue']))
        assert resp.status == 200
        resp = await _call(responder_client, 'GET', ADVERSARIES, headers=dict(KEY=API_KEYS['blue']))
        assert (await resp.json())['auto_response'] == adversary.adversary_id
    assert ResponseService._save_configurations.call_count == len(adversaries)


@pytest.mark.parametrize('team', sorted(API_KEYS))
async def test_the_lists_hold_what_the_plugin_ships(responder_client, team):
    """All of it, as in its data files, and nothing of another plugin."""
    data_svc = BaseService.get_service('data_svc')
    await data_svc.store(Adversary(adversary_id='other', name='of another plugin', plugin='other'))
    await data_svc.store(Ability(ability_id='other', name='of another plugin', plugin='other'))
    for kind, path, key in (('adversaries', ADVERSARIES, 'adversary_id'), ('abilities', ABILITIES, 'ability_id')):
        shipped = [entry for file in _data_files(kind) for part in BaseWorld.strip_yml(file) for entry in (part if isinstance(part, list) else [part])]
        shown = await (await _call(responder_client, 'GET', path, headers=dict(KEY=API_KEYS[team]))).json()
        shown = shown[kind] if kind in shown else shown
        assert len(shipped) >= 4
        assert sorted((each[key], each['name']) for each in shown) == sorted((each['id'], each['name']) for each in shipped)


@pytest.mark.parametrize('value', ['unknown', '', None, 7, [], {}])
async def test_a_refused_change_changes_nothing(responder_client, value):
    """Every route of the plugin that changes something, whatever it is: after a refusal all settings are as before."""
    routes = [route for route in _find_routes() if route[0] != 'GET']
    assert routes
    before, statuses = copy.deepcopy(BaseWorld._app_configuration), {}
    for method, path in routes:
        resp = await responder_client.request(method, path, json=dict(adversary_id=value), headers=dict(KEY=API_KEYS['blue']))
        assert resp.status >= 400
        assert BaseWorld._app_configuration == before
        statuses[path] = resp.status
    assert statuses[UPDATE] == 404
    ResponseService._save_configurations.assert_not_called()
    resp = await _call(responder_client, 'GET', ADVERSARIES, headers=dict(KEY=API_KEYS['blue']))
    assert resp.status == 200


@pytest.mark.parametrize('body', ['', '{', '[]', '{}', '1', 'null', '"adversary_id"'])
async def test_a_change_needs_an_adversary(responder_client, body):
    """What is no JSON object, or names no adversary, is refused, and all settings are as before."""
    before = copy.deepcopy(BaseWorld._app_configuration)
    resp = await responder_client.post(UPDATE, data=body, headers={'KEY': API_KEYS['blue'], 'Content-Type': 'application/json'})
    assert resp.status == 400
    assert '`adversary_id`' in (await resp.json())['error']
    assert BaseWorld._app_configuration == before
    ResponseService._save_configurations.assert_not_called()


@pytest.mark.parametrize('team', sorted(API_KEYS))
async def test_process_trees_are_those_that_the_team_may_see(responder_client, team):
    """The same list as in the store of core, each with its processes and their links."""
    data_svc, executor = BaseService.get_service('data_svc'), Executor(name='psh', platform='windows', command='whoami')
    ability = Ability(ability_id='any', name='any', executors=[executor])
    for access in BaseWorld.Access:
        tree = ProcessTree(host=access.name, ptree_id=access.value + 1)
        tree.access = access
        await tree.add_processnode('guid-%s' % access.name, 7, Link(command='d2hvYW1p', paw=access.name, ability=ability, executor=executor))
        await data_svc.store(tree)
    may_see = (BaseWorld.Access.APP, BaseWorld.Access[team.upper()])

    resp = await _call(responder_client, 'GET', PROCESSTREES, headers=dict(KEY=API_KEYS[team]))
    assert resp.status == 200
    shown = await resp.json()
    assert [list(tree['guid_to_processnode_map']) for tree in shown] == [['guid-%s' % access.name] for access in BaseWorld.Access if access in may_see]
    assert shown == json.loads(json.dumps([tree.display for tree in await data_svc.locate('processtrees') if tree.access in may_see]))
    for access in BaseWorld.Access:
        resp = await _call(responder_client, 'GET', '%s?host=%s' % (PROCESSTREES, access.name), headers=dict(KEY=API_KEYS[team]))
        assert [list(tree['guid_to_processnode_map']) for tree in await resp.json()] == ([['guid-%s' % access.name]] if access in may_see else [])
