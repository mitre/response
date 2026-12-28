"""The plugin's web routes, on core's own API: it checks the caller of each of them. And what the page does with the answers.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import glob
import json
import os
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp.test_utils import TestClient, TestServer

from app.objects.c_ability import Ability
from app.objects.c_adversary import Adversary
from app.objects.c_agent import Agent
from app.objects.secondclass.c_executor import Executor
from app.objects.secondclass.c_link import Link
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response import hook
from plugins.response.app.c_processtree import ProcessTree
from plugins.response.app.response_svc import ResponseService
from plugins.response.tests.core import build_core
from plugins.response.tests.pages import needs_node, on_page

API_KEYS = dict(red='ADMIN123', blue='BLUEADMIN123')  # as set in conf/default.yml
UPDATE = '/api/v2/plugins/response/update'
ADVERSARIES = '/api/v2/plugins/response/adversaries'
ABILITIES = '/api/v2/plugins/response/abilities'
PROCESSTREES = '/api/v2/plugins/response/processtrees'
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
async def responder_client(monkeypatch):
    # update_responder saves the chosen adversary to conf/response.yml; leave the file as it is
    monkeypatch.setattr(ResponseService, '_save_configurations', AsyncMock())
    services = await build_core(monkeypatch)
    data_svc = services['data_svc']
    for filename in _data_files('adversaries'):
        await data_svc.load_yaml_file(Adversary, filename, BaseWorld.Access.BLUE)
    for filename in _data_files('abilities'):
        await data_svc.load_ability_file(filename, BaseWorld.Access.BLUE)

    client = TestClient(TestServer(services['app_svc'].application))
    await client.start_server()
    yield client
    await client.close()


def _data_files(kind):
    return glob.glob(os.path.join('plugins', 'response', 'data', kind, '**', '*.yml'), recursive=True)


async def _store(object_class, id_field, object_id, access, **fields):
    """Store an object that belongs to this access."""
    stored = object_class(**{id_field: object_id, 'name': object_id}, **fields)
    stored.access = access
    await BaseService.get_service('data_svc').store(stored)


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
    """Only a change needs the blue team."""
    resp = await _call(responder_client, method, path, headers=dict(KEY=API_KEYS[team]))
    assert resp.status == (200 if method == 'GET' or team == 'blue' else 403)


async def test_only_the_blue_team_changes_something(responder_client):
    """Every route of the plugin that changes something: the red team is refused, also with an adversary that it may see."""
    await _store(Adversary, 'adversary_id', 'for both', BaseWorld.Access.APP)
    routes = [route for route in _find_routes() if route[0] != 'GET']
    assert routes
    chosen = BaseWorld.get_config(prop='adversary', name='response')
    for adversary_id in ('for both', chosen, 'unknown'):
        before = copy.deepcopy(BaseWorld._app_configuration)
        for method, path in routes:
            resp = await responder_client.request(method, path, json=dict(adversary_id=adversary_id), headers=dict(KEY=API_KEYS['red']))
            assert resp.status == 403
            assert BaseWorld._app_configuration == before
    ResponseService._save_configurations.assert_not_called()

    resp = await responder_client.post(UPDATE, json=dict(adversary_id='for both'), headers=dict(KEY=API_KEYS['blue']))
    assert resp.status == 200
    assert BaseWorld.get_config(prop='adversary', name='response') == 'for both'


async def test_all_routes_answer_when_the_chosen_adversary_was_deleted(responder_client):
    """There is no automatic response then, the plugin starts, and the blue team can choose another adversary."""
    async def ask(method, path, **kwargs):
        resp = await responder_client.request(method, path, headers=dict(KEY=API_KEYS['blue']), **kwargs)
        assert resp.status in (200, 204), (method, path)
        return await resp.json() if resp.status == 200 else None
    services = BaseService.get_services()
    other = BaseWorld.get_config(prop='adversary', name='response')
    before = [await ask('GET', path) for path in (ADVERSARIES, ABILITIES)]
    await _store(Adversary, 'adversary_id', 'own', BaseWorld.Access.BLUE)
    await ask('POST', UPDATE, json=dict(adversary_id='own'))
    await ask('DELETE', '/api/v2/adversaries/own')

    await hook.expansion(services)
    for method, path in _find_routes():
        if method == 'GET':
            await ask(method, path)
    assert [await ask('GET', path) for path in (ADVERSARIES, ABILITIES)] == [dict(before[0], auto_response=None), before[1]]
    red, _ = [await services['data_svc'].store(Agent(paw=group, group=group, host='host-1', platform='windows', executors=['psh'],
                                                     sleep_min=5, sleep_max=5, watchdog=0)) for group in ('red', 'blue')]
    await services['response_svc'].respond_to_pid('42', red, 'visible')
    assert not await services['data_svc'].locate('operations')

    await ask('POST', UPDATE, json=dict(adversary_id=other))
    assert await ask('GET', ADVERSARIES) == before[0]


async def test_an_adversary_of_the_other_team_cannot_be_chosen(responder_client):
    await _store(Adversary, 'adversary_id', 'of red', BaseWorld.Access.RED)
    before = copy.deepcopy(BaseWorld._app_configuration)
    resp = await responder_client.post(UPDATE, json=dict(adversary_id='of red'), headers=dict(KEY=API_KEYS['blue']))
    assert resp.status == 404
    assert BaseWorld._app_configuration == before
    ResponseService._save_configurations.assert_not_called()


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
async def test_the_lists_hold_what_the_team_may_see(responder_client, team):
    """The blue team gets all that the plugin ships, as in its data files. Each team gets its own and what is for both teams, and
    nothing of another plugin."""
    for access in BaseWorld.Access:
        await _store(Adversary, 'adversary_id', access.name, access, plugin='response')
        await _store(Ability, 'ability_id', access.name, access, plugin='response')
    await _store(Adversary, 'adversary_id', 'other', BaseWorld.Access.APP, plugin='other')
    await _store(Ability, 'ability_id', 'other', BaseWorld.Access.APP, plugin='other')
    added = [(access.name, access.name) for access in (BaseWorld.Access.APP, BaseWorld.Access[team.upper()])]
    for kind, path, key in (('adversaries', ADVERSARIES, 'adversary_id'), ('abilities', ABILITIES, 'ability_id')):
        shipped = [entry for file in _data_files(kind) for part in BaseWorld.strip_yml(file) for entry in (part if isinstance(part, list) else [part])]
        assert len(shipped) >= 4
        expected = added + ([(each['id'], each['name']) for each in shipped] if team == 'blue' else [])
        shown = await (await _call(responder_client, 'GET', path, headers=dict(KEY=API_KEYS[team]))).json()
        shown = shown[kind] if kind in shown else shown
        assert sorted((each[key], each['name']) for each in shown) == sorted(expected)


@pytest.mark.parametrize('access, teams', [('APP', ['blue', 'red']), ('BLUE', ['blue'])])
async def test_the_chosen_adversary_is_named_to_who_may_see_it(responder_client, access, teams):
    await _store(Adversary, 'adversary_id', 'chosen', BaseWorld.Access[access])
    BaseWorld.set_config(name='response', prop='adversary', value='chosen')
    for team in sorted(API_KEYS):
        shown = await (await _call(responder_client, 'GET', ADVERSARIES, headers=dict(KEY=API_KEYS[team]))).json()
        assert shown['auto_response'] == ('chosen' if team in teams else None)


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


@needs_node
async def test_the_page_shows_what_the_server_has_and_saves_the_choice(responder_client):
    async def ask(path):
        return await (await _call(responder_client, 'GET', path, headers=dict(KEY=API_KEYS['blue']))).json()
    lists, abilities = await ask(ADVERSARIES), await ask(ABILITIES)
    other = next(adversary['adversary_id'] for adversary in lists['adversaries'] if adversary['adversary_id'] != lists['auto_response'])
    before, after, shown = await on_page(responder_client, API_KEYS['blue'], """
    const values = () => [page.adversaries.value, page.selectedAdversaryId.value, page.abilities.value];
    await open();
    const before = values();
    page.selectedAdversaryId.value = "%s";
    await page.saveAutoResponse();
    await open();
    return [before, values(), known.shown];""" % other)
    assert before == [lists['adversaries'], lists['auto_response'], abilities]
    assert after == [lists['adversaries'], other, abilities] and (await ask(ADVERSARIES))['auto_response'] == other
    assert shown == [['Saved Response!', 'is-success']]


@needs_node
async def test_the_page_of_the_red_team_is_empty_and_saves_nothing(responder_client):
    before = copy.deepcopy(BaseWorld._app_configuration)
    lists, abilities, shown = await on_page(responder_client, API_KEYS['red'], """
    await open();
    const lists = [page.adversaries.value, page.selectedAdversaryId.value];
    await page.saveAutoResponse();
    return [lists, page.abilities.value, known.shown];""")
    assert (lists, abilities, shown) == ([[], None], [], [['Error saving response', 'is-danger']])
    assert BaseWorld._app_configuration == before


@needs_node
async def test_the_page_says_that_a_request_failed(responder_client):
    """Finds the functions that ask the server itself."""
    shown = await on_page(responder_client, 'wrong', """const messages = {};
    for (const name of functions) {
      known.asked.length = known.shown.length = 0;
      await page[name]();
      if (known.asked.length) messages[name] = [...known.shown];
    }
    return messages;""")
    assert len(shown) >= 3
    assert {name: messages for name, messages in shown.items() if [kind for _, kind in messages] != ['is-danger']} == {}
