"""The plugin's response operations hold blue agents only.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import ast
import asyncio
import copy
import glob
import os
import pickle
from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.api.v2.managers.agent_api_manager import AgentApiManager
from app.objects.c_ability import Ability
from app.objects.c_adversary import Adversary, DEFAULT_OBJECTIVE_ID
from app.objects.c_agent import Agent
from app.objects.c_obfuscator import Obfuscator
from app.objects.c_objective import Objective
from app.objects.c_planner import Planner
from app.objects.secondclass.c_executor import Executor
from app.objects.secondclass.c_link import Link
from app.service.app_svc import AppService
from app.service.contact_svc import ContactService
from app.service.data_svc import DataService
from app.service.knowledge_svc import KnowledgeService
from app.service.rest_svc import RestService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response.app.response_svc import ResponseService

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
RESPONSE_CONF = os.path.join(PLUGIN_DIR, 'conf', 'response.yml')
ADVERSARIES_DIR = os.path.join(PLUGIN_DIR, 'data', 'adversaries')


@pytest.fixture
async def services(monkeypatch):
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(BaseWorld._app_configuration))
    monkeypatch.setattr(BaseService, '_services', dict(BaseService._services))
    BaseWorld.apply_config('response', BaseWorld.strip_yml(RESPONSE_CONF)[0])
    data_svc = DataService()
    RestService()
    ContactService()
    await data_svc.store(Planner(name='batch', planner_id='batch', module='app.planners.batch', params={}))
    await data_svc._verify_default_objective_exists()
    adversary_id = BaseWorld.get_config(prop='adversary', name='response')
    await data_svc.load_yaml_file(Adversary, os.path.join(ADVERSARIES_DIR, '%s.yml' % adversary_id),
                                  BaseWorld.Access.BLUE)
    return BaseService.get_services()


@pytest.fixture
def no_waits(monkeypatch):
    sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, 'sleep', lambda delay, *args: sleep(0, *args))


def _agent(paw, group):
    return Agent(paw=paw, group=group, host='host-1', platform='windows', executors=['psh'],
                 sleep_min=5, sleep_max=5, watchdog=0)


def _paws(operation):
    return {agent.paw for agent in operation.agents}


async def _start_response_operations(services):
    """Build and store the visible and hidden operations the way respond_to_pid does."""
    response_svc = ResponseService(services)
    await response_svc.refresh_blue_agents_abilities()
    for op_type in ('visible', 'hidden'):
        await response_svc.create_operation(source=await response_svc.create_fact_source(), op_type=op_type)
        await services['data_svc'].store(response_svc.ops[op_type])
    return response_svc.ops


@pytest.mark.parametrize('objective_id, name', [(DEFAULT_OBJECTIVE_ID, 'default'), (DEFAULT_OBJECTIVE_ID, 'renamed'), ('own', 'default')])
async def test_operations_have_the_default_objective(services, objective_id, name):
    services['data_svc'].ram['objectives'] = [Objective(id='other', name='other'), Objective(id=objective_id, name=name)]
    ops = await _start_response_operations(services)
    assert {(op.objective.id, op.objective.name) for op in ops.values()} == {(objective_id, name)}


async def test_operations_start_whatever_a_user_names_the_objects(services):
    """The objects are all that the plugin finds in the data service. Only a planner is known by its name."""
    renamed = [obj for kind, objects in services['data_svc'].ram.items() if kind != 'planners' for obj in objects]
    assert {type(obj) for obj in renamed} >= {Adversary, Objective}
    for obj in renamed:
        obj.name = 'renamed'
    ops = await _start_response_operations(services)
    assert [op.objective.name for op in ops.values()] == [op.adversary.name for op in ops.values()] == ['renamed', 'renamed']


async def test_operations_keep_their_access(services):
    ops = await _start_response_operations(services)
    assert ops['visible'].access == BaseWorld.Access.BLUE
    assert ops['hidden'].access == BaseWorld.Access.HIDDEN
    assert not ops['visible'].group


async def test_hidden_operation_holds_blue_agents_after_a_new_agent_arrives(services):
    data_svc, contact_svc = services['data_svc'], services['contact_svc']
    await data_svc.store(_agent('bluepaw', 'blue'))
    ops = await _start_response_operations(services)

    red_agent = await data_svc.store(_agent('redpaw', 'red'))
    await contact_svc._add_agent_to_operation(red_agent)

    assert _paws(ops['hidden']) == {'bluepaw'}


async def test_hidden_operation_gathers_only_blue_agents_when_agents_are_read_again(services):
    data_svc, contact_svc = services['data_svc'], services['contact_svc']
    await data_svc.store(_agent('bluepaw', 'blue'))
    ops = await _start_response_operations(services)

    for paw in ('redpaw', 'redpaw2'):
        await data_svc.store(_agent(paw, 'red'))
    blue_agent = await data_svc.store(_agent('bluepaw2', 'blue'))
    await contact_svc._add_agent_to_operation(blue_agent)
    for operation in ops.values():
        await operation.update_operation_agents(services)

    assert _paws(ops['hidden']) == {'bluepaw', 'bluepaw2'}
    assert all(agent.access == BaseWorld.Access.BLUE for agent in ops['hidden'].agents)


async def test_hidden_operation_keeps_blue_agents_after_save_and_restore(services):
    data_svc = services['data_svc']
    await data_svc.store(_agent('bluepaw', 'blue'))
    ops = await _start_response_operations(services)

    restored = pickle.loads(pickle.dumps(ops['hidden']))
    await data_svc.store(_agent('redpaw', 'red'))
    await restored.update_operation_agents(services)

    assert _paws(restored) == {'bluepaw'}


async def _prepare_response(services, limits):
    """Store an adversary with three commands, a blue and a red agent. Returns the two agents."""
    data_svc = services['data_svc']
    BaseWorld.apply_config('main', {'app.contact.http': 'http://127.0.0.1:8888', 'plugins': []})
    data_svc.add_service('event_svc', MagicMock(fire_event=AsyncMock()))
    KnowledgeService()
    await data_svc.store(Obfuscator(name='plain-text', description='', module='app.obfuscators.plain_text'))
    for obj in await data_svc.locate('objectives'):
        obj.limits = limits
    for i in range(3):
        await data_svc.store(Ability(ability_id=str(i), name=str(i), tactic='test', access=BaseWorld.Access.BLUE,
                                     executors=[Executor(name='psh', platform='windows', command='run %d' % i)]))
    await data_svc.store(Adversary(adversary_id='steps', name='steps', atomic_ordering=['0', '1', '2']))
    BaseWorld.set_config('response', 'adversary', 'steps')
    return await data_svc.store(_agent('bluepaw', 'blue')), await data_svc.store(_agent('redpaw', 'red'))


def _answer(agent, instruction):
    link = next(link for link in agent.links if link.unique == instruction.id)
    link.status, link.finish, link.facts = 0, link.get_current_timestamp(), [None]


async def _respond(services, limits, decide=None):
    """Answer one process while the blue agent asks for work. Returns the visible operation and the ids of the commands the agent got."""
    contact_svc = services['contact_svc']
    blue, red = await _prepare_response(services, limits)
    response_svc, given = ResponseService(services), []
    response = asyncio.ensure_future(response_svc.respond_to_pid('42', red, 'visible'))
    for _ in range(300):
        await asyncio.sleep(0)
        for link in blue.links if decide else ():
            decide(link)
        for instruction in await contact_svc._get_instructions(blue):
            given.append(instruction.id)
            _answer(blue, instruction)
        if response.done():
            break
    assert response.done(), 'The response waits for ever.'
    response.result()
    return response_svc.ops['visible'], given


@pytest.mark.parametrize('limits, steps', [({}, 3), (dict(max_steps=1), 1), (dict(max_minutes=0), 0), (None, 0)])
async def test_response_keeps_to_the_limits_of_the_objective(services, no_waits, limits, steps):
    operation, given = await _respond(services, limits)
    assert len(operation.chain) == 3
    assert [link.unique for link in operation.chain if not link.refused] == given
    assert len(given) == steps


async def test_response_does_not_wait_for_a_command_that_is_ignored(services, no_waits):
    """Every state in which nobody waits for a command, not only the one that a limit gives."""
    states = [status for status in Link.states.fget(Link).values() if Link(command='', paw='', status=status, ability=None, executor=None).can_ignore()]
    assert len(states) >= 2
    for status in states:
        def decide(link):
            link.status = status if not link.collect else link.status
        operation, given = await _respond(services, {}, decide)
        assert not given
        assert operation.chain and not any(link.finish for link in operation.chain)


async def _delete(services, agent):
    manager = AgentApiManager(services['data_svc'], None)
    await manager.remove_object_from_memory_by_id(identifier=agent.paw, ram_key='agents', id_property='paw')


async def _delete_in_old_api(services, agent):
    await services['rest_svc'].delete_agent(dict(paw=agent.paw))


async def _take_trust(services, agent):
    AgentApiManager(services['data_svc'], None).find_and_update_object('agents', dict(trusted=False), dict(paw=agent.paw))


async def _stay_silent(services, agent):
    """The check of core that looks for agents nobody has heard of. It repeats for ever."""
    agent.last_trusted_seen -= timedelta(days=1)
    check = asyncio.ensure_future(AppService(None).start_sniffer_untrusted_agents())
    for _ in range(20):
        await asyncio.sleep(0)
    check.cancel()


async def _stop(services, agent):
    await agent.kill()
    await _stay_silent(services, agent)


async def _delete_and_come_back(services, agent):
    """The new agent has the same paw. It leaves, too."""
    await _delete(services, agent)
    returned = await services['data_svc'].store(_agent(agent.paw, 'blue'))
    assert returned is not agent
    for _ in range(20):
        await asyncio.sleep(0)
    await _stay_silent(services, returned)


@pytest.mark.parametrize('has_command', [False, True])
@pytest.mark.parametrize('leave', [_delete, _delete_in_old_api, _take_trust, _stay_silent, _stop, _delete_and_come_back])
async def test_response_does_not_wait_for_an_agent_that_is_gone(services, no_waits, leave, has_command):
    """The other blue agent of the host still gets its commands."""
    BaseWorld.apply_config('agents', dict(untrusted_timer=90))
    contact_svc = services['contact_svc']
    blue, red = await _prepare_response(services, {})
    other = await services['data_svc'].store(_agent('bluepaw2', 'blue'))
    response = asyncio.ensure_future(ResponseService(services).respond_to_pid('42', red, 'visible'))
    while not blue.links:
        await asyncio.sleep(0)
    if has_command:
        assert await contact_svc._get_instructions(blue)
    for _ in range(20):
        await asyncio.sleep(0)
    assert not response.done()
    await leave(services, blue)
    given = 0
    for _ in range(300):
        await asyncio.sleep(0)
        for instruction in await contact_svc._get_instructions(other):
            _answer(other, instruction)
            given += 1
        if response.done():
            break
    is_done = response.done()
    response.cancel()
    assert is_done, 'The response waits for ever.'
    assert given == 3


def test_every_wait_of_the_plugin_is_known():
    """A loop that sleeps has to end when what it waits for is gone. A new one needs a test like the one above."""
    waits = []
    # What the server runs. The payloads run on the computer of an agent.
    for path in [os.path.join(PLUGIN_DIR, 'hook.py'), *glob.glob(os.path.join(PLUGIN_DIR, 'app', '**', '*.py'), recursive=True)]:
        with open(path, encoding='utf-8') as file:
            tree = ast.parse(file.read())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                loops = [loop for loop in ast.walk(function) if isinstance(loop, (ast.While, ast.For, ast.AsyncFor))]
                waits += [function.name for loop in loops if any(isinstance(node, ast.Attribute) and node.attr == 'sleep' or
                                                                 isinstance(node, ast.Name) and node.id == 'sleep' for node in ast.walk(loop))]
    assert set(waits) == {'wait_for_link_completion'}
