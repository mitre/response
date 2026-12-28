"""The plugin's response operations hold blue agents only.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import ast
import asyncio
import contextlib
import contextvars
import copy
import functools
import glob
import itertools
import json
import logging
import os
import pickle
import re
import string
import sys
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.api.v2.managers.agent_api_manager import AgentApiManager
from app.contacts.contact_websocket import Handler
from app.objects.c_ability import Ability
from app.objects.c_adversary import Adversary, DEFAULT_OBJECTIVE_ID
from app.objects.c_agent import Agent
from app.objects.c_obfuscator import Obfuscator
from app.objects.c_objective import Objective
from app.objects.c_operation import Operation
from app.objects.c_planner import Planner
from app.objects.secondclass.c_executor import Executor
from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_link import Link
from app.objects.secondclass.c_parserconfig import ParserConfig
from app.service.app_svc import AppService
from app.service.contact_svc import ContactService
from app.service.data_svc import DataService
from app.service.event_svc import EventService
from app.service.knowledge_svc import KnowledgeService
from app.service.learning_svc import LearningService
from app.service.rest_svc import RestService
from app.utility.base_planning_svc import BasePlanningService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response.app.agent_values import FORMS
from plugins.response.app.c_processtree import ProcessTree
from plugins.response.app.parsers.processguids import Parser
from plugins.response.app.response_svc import ResponseService, handle_link_completed

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
RESPONSE_CONF = os.path.join(PLUGIN_DIR, 'conf', 'response.yml')
DATA_FILES = glob.glob(os.path.join(PLUGIN_DIR, 'data', '**', '*.yml'), recursive=True)
ADVERSARIES_DIR = os.path.join(PLUGIN_DIR, 'data', 'adversaries')
ROUNDS = 300  # turns of the event loop, many more than a response needs
PID = '42'  # of the process that the red agent started
RED_AGENT_PID = 7
LOG_LEVEL = logging.INFO  # what a server writes in its log when nobody asks for more
IN_RESPONSE = contextvars.ContextVar('in_response', default=False)  # a task that is started in a response has it, too


@pytest.fixture
async def services(monkeypatch):
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(BaseWorld._app_configuration))
    monkeypatch.setattr(BaseService, '_services', dict(BaseService._services))
    BaseWorld.apply_config('response', BaseWorld.strip_yml(RESPONSE_CONF)[0])
    data_svc = DataService()
    AppService(None)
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
    BaseWorld.apply_config('agents', dict(untrusted_timer=90))
    services['contact_svc'].contacts.append(SimpleNamespace(name='websocket', handler=Handler(services)))
    EventService().fire_event = AsyncMock()
    await ResponseService.register_handler(services['event_svc'])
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
    for _ in range(ROUNDS):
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


async def _take_trust(services, agent):
    AgentApiManager(services['data_svc'], None).find_and_update_object('agents', dict(trusted=False), dict(paw=agent.paw))


async def _stay_silent(services, agent):
    """The check of core that looks for agents nobody has heard of. It repeats for ever."""
    agent.last_trusted_seen -= timedelta(days=1)
    check = asyncio.ensure_future(services['app_svc'].start_sniffer_untrusted_agents())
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
@pytest.mark.parametrize('leave', [_delete, _take_trust, _stay_silent, _stop, _delete_and_come_back])
async def test_response_does_not_wait_for_an_agent_that_is_gone(services, no_waits, leave, has_command):
    """The other blue agent of the host still gets its commands."""
    contact_svc = services['contact_svc']
    blue, red = await _prepare_response(services, {})
    other = await services['data_svc'].store(_agent('bluepaw2', 'blue'))
    response = asyncio.ensure_future(ResponseService(services).respond_to_pid('42', red, 'visible'))
    for _ in range(ROUNDS):
        await asyncio.sleep(0)
        if blue.links or response.done():
            break
    if response.done():
        response.result()
    assert blue.links, 'The agent never gets a command.'
    if has_command:
        assert await contact_svc._get_instructions(blue)
    for _ in range(20):
        await asyncio.sleep(0)
    assert not response.done()
    await leave(services, blue)
    given = 0
    for _ in range(ROUNDS):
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


def _named_objects():
    """The settings of the plugin that name an object it ships: the setting and the ID."""
    shipped = {os.path.splitext(os.path.basename(path))[0] for path in DATA_FILES}
    return [(prop, value) for prop, value in BaseWorld.strip_yml(RESPONSE_CONF)[0].items() if value in shipped]


def test_the_settings_name_objects():
    assert len(_named_objects()) >= 3


async def _load_abilities(services):
    for path in DATA_FILES:
        if path.startswith(os.path.join(PLUGIN_DIR, 'data', 'abilities')):
            await services['data_svc'].load_ability_file(path, BaseWorld.Access.BLUE)
    await services['data_svc'].apply('processtrees')


async def _tell_plugin(services, agent, link_id='1', pid=PID):
    """An agent finished a command, and core tells the plugin, also what core does with an error of the plugin. The listener is
    the one that core made for the plugin, so that it has all that core asks of one."""
    core = (await services['contact_svc'].get_contact('websocket')).handler
    listener, = core.handles
    request = SimpleNamespace(path='/' + listener.tag, headers=dict(Authorization=listener.authorization))
    event = json.dumps(dict(agent=dict(paw=agent.paw), pid=pid, link_id=link_id, access=agent.access.value))
    token = IN_RESPONSE.set(True)
    try:
        await core.handle(SimpleNamespace(request=request, recv=AsyncMock(return_value=event)))
    finally:
        IN_RESPONSE.reset(token)


@pytest.mark.parametrize('prop, object_id', _named_objects())
async def test_the_log_names_an_object_of_the_settings_that_is_gone(services, monkeypatch, caplog, prop, object_id):
    """What the log shows by default says what is missing."""
    data_svc = services['data_svc']
    adversary_id = BaseWorld.get_config('adversary', 'response')
    _, red = await _prepare_response(services, {})
    BaseWorld.set_config('response', 'adversary', adversary_id)
    await _load_abilities(services)
    monkeypatch.setattr(ResponseService, 'wait_for_link_completion', AsyncMock())
    ResponseService(services)
    caplog.set_level(LOG_LEVEL)

    async def lines():
        caplog.clear()
        await _tell_plugin(services, red)
        return [line for line in caplog.messages if object_id in line and 'does not exist' in line]

    assert not await lines()
    kind, gone = next((kind, obj) for kind, objects in data_svc.ram.items() for obj in objects if obj.unique == object_id)
    data_svc.ram[kind].remove(gone)
    assert await lines(), 'The setting %s names nothing, and the log does not say so.' % prop


async def test_the_log_says_that_the_adversary_is_empty(services, no_waits, caplog):
    _, red = await _prepare_response(services, {})
    adversary = await _set_adversary(services)
    ResponseService(services)
    caplog.set_level(LOG_LEVEL)
    adversary.atomic_ordering = []
    await _tell_plugin(services, red)
    assert [line for line in caplog.messages if adversary.adversary_id in line and 'has no abilities' in line]


async def _get_blue_agent(services):
    return (await services['data_svc'].locate('agents', dict(paw='bluepaw')))[0]


@pytest.mark.parametrize('pid', ['', ' ', 'text', '42 43', '42\n43', '4.2', '-1', '0x2a', '4%s2' % string.punctuation, '4' * 1000, None, True, 4.2, [42], {}], ids=repr)
async def test_no_response_to_a_process_id_that_is_not_a_whole_number(services, monkeypatch, caplog, pid):
    """The log names the command and the agent. It does not repeat what the agent sent."""
    _, red = await _prepare_response(services, {})
    monkeypatch.setattr(ResponseService, 'wait_for_link_completion', AsyncMock())
    ResponseService(services)
    caplog.set_level(LOG_LEVEL)
    await _tell_plugin(services, red, link_id='abc', pid=pid)
    assert not (await _get_blue_agent(services)).links and not services['data_svc'].ram['operations']
    line, = caplog.records
    assert line.levelno == logging.WARNING and not line.exc_info
    assert 'command abc' in line.getMessage() and red.paw in line.getMessage() and 'not a whole number' in line.getMessage()
    assert not str(pid).strip() or str(pid) not in line.getMessage()


@pytest.mark.parametrize('pid', [PID, int(PID), ' %s\r\n' % PID, '0', str(2 ** 64 - 1)], ids=repr)
async def test_response_to_a_whole_number(services, monkeypatch, caplog, pid):
    """An agent sends it as a number or as text."""
    _, red = await _prepare_response(services, {})
    monkeypatch.setattr(ResponseService, 'wait_for_link_completion', AsyncMock())
    ResponseService(services)
    caplog.set_level(LOG_LEVEL)
    await _tell_plugin(services, red, pid=pid)
    assert [link.pin for link in (await _get_blue_agent(services)).links] == [int(pid)] * 3
    assert not caplog.records


def _guid(pid, time=1):
    """A PID can come back later, the GUID is a new one."""
    return 'guid-%s-%s' % (pid, time)


def _pid(guid):
    return guid.split('-')[1]


def _process(guid, parent_guid):
    """One process in the form in which the Sysmon abilities read it."""
    return ['ProcessGuid: {%s}' % guid, 'ProcessId: %s' % _pid(guid), 'ParentProcessGuid: {%s}' % parent_guid, 'ParentProcessId: %s' % _pid(parent_guid)]


STARTED, RED_AGENT = _guid(PID), _guid(RED_AGENT_PID)


def _family(tree):
    """The processes below the one that the red agent started: each GUID with the GUID of its parent. tree[i] is the number of the
    parent of process i + 1, and 0 is the one that the red agent started. The PIDs come back after three processes."""
    guids = [STARTED, *(_guid(100 + number % 3, number) for number in range(len(tree)))]
    return {guid: guids[parent] for guid, parent in zip(guids[1:], tree)}


FAMILY = _family((0, 0, 1))  # two child processes, and the first of them has one


def _outputs():
    """What the first command of the adversary can report: a parent, a line that is not there, more than one process, nothing."""
    whole, other = _process(STARTED, RED_AGENT), _process(STARTED, _guid(RED_AGENT_PID + 1))
    later = _process(_guid(PID, time=2), RED_AGENT)
    twice = pytest.mark.xfail(strict=True, reason='Of several processes with the PID of the red command, the process tree gets the last one, '
                                                  'and the search for child processes starts at the first')
    return [pytest.param(whole, id='the red agent is the parent'), pytest.param(other, id='another process is the parent'),
            pytest.param([], id='nothing'), pytest.param(whole + later, id='the PID twice', marks=twice),
            pytest.param(other + later, id='the PID twice, first from another parent', marks=twice),
            *(pytest.param([line for line in whole if line != left_out], id='without ' + left_out.split(':')[0]) for left_out in whole)]


async def _set_adversary(services):
    return (await services['data_svc'].locate('adversaries', dict(adversary_id=BaseWorld.get_config('adversary', 'response'))))[0]


async def _prepare_shipped_adversary(services):
    """The adversary that the settings name, its abilities, and what core needs to read the output of a command."""
    adversary_id, results = BaseWorld.get_config('adversary', 'response'), {}
    await _prepare_response(services, {})
    BaseWorld.set_config('response', 'adversary', adversary_id)
    await _load_abilities(services)
    LearningService()
    services['data_svc'].add_service('file_svc', SimpleNamespace(write_result_file=results.__setitem__, read_result_file=results.__getitem__))


async def _start_again(services):
    """Nothing is left of an earlier response. Returns a blue and a red agent."""
    services['data_svc'].ram.update(agents=[], operations=[], processtrees=[], sources=[])
    ResponseService(services)
    red = await services['data_svc'].store(_agent('redpaw', 'red'))
    red.pid = RED_AGENT_PID
    return await services['data_svc'].store(_agent('bluepaw', 'blue')), red


async def _report(services, agent, link, output):
    await services['contact_svc'].handle_heartbeat(paw=agent.paw, results=[dict(id=link.id, pid='1', status='0', output=BaseWorld.encode_string(output))])


def _is_search(link):
    return link.ability.ability_id == BaseWorld.get_config('child_process_ability', 'response')


def _asked(link):
    """The GUID that a command looks for."""
    return re.search(r'guid-[\d-]+', BaseWorld.decode_bytes(link.command)).group()


def _children(family, guid):
    """What the agent reports when a command asks for the children of a process."""
    return [line for child, parent in family.items() if parent == guid for line in _process(child, parent)]


async def _respond_with_shipped_adversary(services, output, family=FAMILY, find=_children, pid=PID):
    """The blue agent reports this output for its first command, and find(family, GUID) for each command that asks for the
    children of a process. Core reads it with the parsers of the abilities. Returns the links of the blue agent."""
    blue, red = await _start_again(services)
    response = asyncio.ensure_future(_tell_plugin(services, red, pid=pid))
    for _ in range(ROUNDS):
        await asyncio.sleep(0)
        for instruction in await services['contact_svc']._get_instructions(blue):
            link = next(link for link in blue.links if link.unique == instruction.id)
            is_first = link.ability.ability_id == BaseWorld.get_config('collect_guid_ability', 'response')
            await _report(services, blue, link, '\r\n'.join(output if is_first else find(family, _asked(link)) if _is_search(link) else []))
        if response.done():
            break
    is_done = response.done()
    response.cancel()
    assert is_done, 'The response waits for ever.'
    return blue.links


async def _respond_to_elasticsearch(services):
    """A blue agent that asks Elasticsearch has found two events. Returns the links of its operation."""
    blue, _ = await _start_again(services)
    executor = Executor(name='elasticsearch', platform='linux', command='any')
    link = Link(command='', paw=blue.paw, ability=Ability(ability_id='hunt', executors=[executor]), executor=executor)
    operation = await services['data_svc'].store(Operation(name='hunt', agents=[blue], access=BaseWorld.Access.BLUE, state='running'))
    operation.add_link(link)
    await _report(services, blue, link, json.dumps([dict(event=1), dict(event=2)]))
    await _tell_plugin(services, blue, link.id)
    return operation.chain


async def _check_every_step(services, links, caplog):
    """Each step of the adversary gave a command, or the log says why not, and no error ended the response."""
    steps, given = (await _set_adversary(services)).atomic_ordering, {link.ability.ability_id for link in links}
    reasons = [line for line in caplog.messages if line.startswith('No command for ability')]
    assert len(steps) >= 4
    assert not [step for step in steps if step not in given and not [line for line in reasons if step in line]]
    assert not [record for record in caplog.records if record.levelno >= logging.ERROR], caplog.text


@pytest.mark.parametrize('output', _outputs())
async def test_every_step_gives_a_command_or_a_reason_whatever_the_agent_reports(services, no_waits, caplog, output):
    caplog.set_level(LOG_LEVEL)
    await _prepare_shipped_adversary(services)
    await _check_every_step(services, await _respond_with_shipped_adversary(services, output), caplog)


def _fits(link):
    """True if the command is the one of its ability, with a value of the right form at each place."""
    text = link.executor.command.replace('\n', '')
    parts = re.split(BasePlanningService.re_variable, text)
    pattern = ''.join(FORMS[part].pattern if number % 2 else re.escape(part) for number, part in enumerate(parts))
    return re.fullmatch(pattern, BaseWorld.decode_bytes(link.command))


@pytest.mark.parametrize('place, of_child', [('pid', False), *itertools.product([line.split(':')[0] for line in _process(STARTED, RED_AGENT)], [False, True])])
async def test_a_command_holds_only_values_with_their_form(services, no_waits, caplog, place, of_child):
    """Whatever the red agent or the blue agent reports at one place, for the process itself or for its child processes."""
    caplog.set_level(LOG_LEVEL)
    await _prepare_shipped_adversary(services)
    await _search_before_other_steps(services)
    other = 'a%sb' % string.punctuation

    def change(lines):
        return [re.sub(r'(?<=: )({?)[^}]*(}?)$', lambda match: match[1] + other + match[2], line) if line.startswith(place + ':') else line for line in lines]

    def find(family, guid):
        return change(_children(family, guid)) if of_child else _children(family, guid)

    output = _process(STARTED, RED_AGENT)
    links = await _respond_with_shipped_adversary(services, output if of_child else change(output), find=find, pid=other if place == 'pid' else PID)
    assert not [BaseWorld.decode_bytes(link.command) for link in links if not _fits(link)]
    assert not links if place == 'pid' else links
    assert not [record for record in caplog.records if record.levelno >= logging.ERROR], caplog.text
    assert other not in caplog.text


async def _get_commands(services, **given):
    return [BaseWorld.decode_bytes(link.command) for link in await _respond_with_shipped_adversary(services, _process(STARTED, RED_AGENT), **given)]


@pytest.mark.parametrize('pid', [int(PID), ' %s\r\n' % PID], ids=repr)
async def test_the_response_is_the_same_however_the_process_id_is_written(services, no_waits, pid):
    await _prepare_shipped_adversary(services)
    expected = await _get_commands(services)
    assert len(expected) > len(FAMILY)
    assert await _get_commands(services, pid=pid) == expected


async def test_the_response_is_the_same_however_the_time_range_is_written(services, no_waits, caplog):
    """A user sets it. With a setting that is no number the default is used, and the log says so."""
    await _prepare_shipped_adversary(services)
    expected, time_range = await _get_commands(services), BaseWorld.get_config('search_time_range_msecs', 'response')
    for setting in (float(time_range), '%e' % time_range, ' %d ' % time_range):
        BaseWorld.get_config(name='response')['search_time_range_msecs'] = setting
        assert await _get_commands(services) == expected, setting
    assert not [line for line in caplog.messages if 'search_time_range_msecs' in line]
    for setting in (None, '', 'ten minutes', [600000], 0, -1, 0.1, 'inf', 'nan'):
        BaseWorld.get_config(name='response')['search_time_range_msecs'] = setting
        caplog.clear()
        assert await _get_commands(services) == expected, setting
        assert [line for line in caplog.messages if 'search_time_range_msecs is %s ' % setting in line]


async def test_response_goes_on_when_another_process_is_the_parent(services, no_waits):
    """The child processes are the last step. It needs only the GUID of the process that the red agent started."""
    await _prepare_shipped_adversary(services)
    links = await _respond_with_shipped_adversary(services, _process(STARTED, _guid(RED_AGENT_PID + 1)))
    assert [link for link in links if _is_search(link)]


async def _search_before_other_steps(services):
    """The search for child processes needs only the first step, so another adversary can have it as the second one."""
    adversary = await _set_adversary(services)
    adversary.atomic_ordering.insert(1, adversary.atomic_ordering.pop(adversary.atomic_ordering.index(BaseWorld.get_config('child_process_ability', 'response'))))


def _nodes(services):
    """The process tree of the host: each GUID with its PID, its parent and its children."""
    tree, = services['data_svc'].ram['processtrees']
    return {guid: (node.pid, node.parent_guid, sorted(node.child_guids)) for guid, node in tree.guid_to_processnode_map.items()}


def _trees():
    """Every way in which up to four processes can descend from the one that the red agent started, and a line that is longer than the search goes."""
    depth = BaseWorld.strip_yml(RESPONSE_CONF)[0]['child_process_recursion_depth']
    return [*(tree for size in range(5) for tree in itertools.product(*(range(parent + 1) for parent in range(size)))), tuple(range(depth + 2))]


@pytest.mark.parametrize('tree', _trees(), ids=str)
async def test_the_search_finds_every_process_that_the_red_command_started(services, no_waits, caplog, tree):
    """The agent is asked once for the children of each process, down to the depth of the settings. All of them are in the
    process tree, each with its own PID and parent, and the steps after the search get their command."""
    caplog.set_level(LOG_LEVEL)
    await _prepare_shipped_adversary(services)
    await _search_before_other_steps(services)
    family, levels = _family(tree), {STARTED: 0}
    for guid, parent in family.items():
        levels[guid] = levels[parent] + 1
    depth = BaseWorld.get_config('child_process_recursion_depth', 'response')

    links = await _respond_with_shipped_adversary(services, _process(STARTED, RED_AGENT), family)

    await _check_every_step(services, links, caplog)
    assert not _is_search(links[-1])
    assert sorted(_asked(link) for link in links if _is_search(link)) == sorted(guid for guid, level in levels.items() if level < depth)
    found = [guid for guid, level in levels.items() if level <= depth]
    assert _nodes(services) == {guid: (int(_pid(guid)), family.get(guid), sorted(child for child in found if family.get(child) == guid)) for guid in found}
    tree, = services['data_svc'].ram['processtrees']
    assert {pid: sorted(guids) for pid, guids in tree.pid_to_guids_map.items()} == {int(_pid(guid)): sorted(g for g in found if _pid(g) == _pid(guid)) for guid in found}
    assert all([await tree.find_original_processes_by_pid(pid) == [int(PID)] * len(guids) for pid, guids in tree.pid_to_guids_map.items()])


@pytest.mark.parametrize('left_out', _process(*list(FAMILY.items())[0]))
async def test_the_search_goes_on_when_a_line_of_a_child_process_is_missing(services, no_waits, caplog, left_out):
    """No other process gets the PID of its neighbour."""
    caplog.set_level(LOG_LEVEL)
    await _prepare_shipped_adversary(services)
    await _search_before_other_steps(services)
    told = []

    def find(family, guid):
        lines = [line for line in _children(family, guid) if line != left_out]
        told.extend(lines)
        return lines

    links = await _respond_with_shipped_adversary(services, _process(STARTED, RED_AGENT), find=find)
    await _check_every_step(services, links, caplog)
    nodes = _nodes(services)
    assert set(nodes) == {STARTED, *(guid for guid in FAMILY if 'ProcessGuid: {%s}' % guid in told)}
    assert all(pid in (None, int(_pid(guid))) for guid, (pid, _, _) in nodes.items())


async def test_the_search_asks_once_for_each_process(services, no_waits, caplog):
    """Also when the agent reports a process again, as its own child or as that of another one."""
    caplog.set_level(LOG_LEVEL)
    await _prepare_shipped_adversary(services)
    everything = [line for guid in (STARTED, *FAMILY) for line in _process(guid, STARTED)]
    links = await _respond_with_shipped_adversary(services, _process(STARTED, RED_AGENT), find=lambda *_: everything)
    await _check_every_step(services, links, caplog)
    assert [_asked(link) for link in links if _is_search(link)] == [STARTED, *FAMILY]
    assert {guid: parent for guid, (_, parent, _) in _nodes(services).items()} == {STARTED: None, **dict.fromkeys(FAMILY, STARTED)}


async def test_a_child_process_is_linked_to_its_own_parent(services, no_waits):
    await _prepare_shipped_adversary(services)
    links = await _respond_with_shipped_adversary(services, _process(STARTED, RED_AGENT))
    assert {r.target.value: r.source.value for link in links for r in link.relationships if r.edge == 'has_childprocess_guid'} == FAMILY


@pytest.mark.xfail(strict=True, reason='The process that only the step names is not in the process tree, so its child processes cannot be added')
async def test_the_search_can_start_at_a_process_that_the_step_names(services, no_waits, caplog):
    caplog.set_level(LOG_LEVEL)
    await _prepare_shipped_adversary(services)
    await _search_before_other_steps(services)
    adversary, named = await _set_adversary(services), _guid(RED_AGENT_PID + 1)
    adversary.atomic_ordering[1] = dict(ability_id=adversary.atomic_ordering[1], metadata=dict(
        step_id='own', executor_facts=dict(windows=[dict(trait='host.process.guid', value=named)])))
    links = await _respond_with_shipped_adversary(services, _process(STARTED, RED_AGENT), find=lambda *_: _process(_guid(100), named))
    assert named in [_asked(link) for link in links if _is_search(link)]
    assert not _is_search(links[-1]), caplog.text


@contextlib.contextmanager
def _before_each_line(visit):
    """Call visit(way) before each line of the plugin that runs in a response, below the listener. The way is the line and the
    lines that called it."""
    listener = handle_link_completed.__code__
    folder = os.path.dirname(listener.co_filename)

    def way(frame):
        while frame:
            if frame.f_code.co_filename.startswith(folder):
                yield '%s:%d' % (os.path.relpath(frame.f_code.co_filename, folder), frame.f_lineno)
            frame = frame.f_back

    def trace(frame, event, _):
        if not IN_RESPONSE.get() or frame.f_code is listener or not frame.f_code.co_filename.startswith(folder):
            return None
        if event == 'line':
            visit(' from '.join(way(frame)))
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        yield
    finally:
        sys.settrace(before)


def _plant(way, planted, here):
    if here == way:
        planted.append(way)
        raise RuntimeError('planted at %s.' % way)


async def test_the_log_shows_an_error_at_any_line_of_a_response(services, no_waits, caplog):
    """Whatever ends a response early, the log says so by default. An error is planted at each line that a response runs, once for
    each way that leads there: a caller can hide what another one shows."""
    await _prepare_shipped_adversary(services)
    caplog.set_level(LOG_LEVEL)
    planted, hidden = [], []
    for respond in (*(functools.partial(_respond_with_shipped_adversary, output=_process(STARTED, _guid(parent))) for parent in (RED_AGENT_PID, RED_AGENT_PID + 1)),
                    _respond_to_elasticsearch):
        ways = []
        with _before_each_line(ways.append):
            await respond(services)
        for way in dict.fromkeys(ways):
            if way in planted:
                continue
            caplog.clear()
            with _before_each_line(functools.partial(_plant, way, planted)):
                await respond(services)
            assert planted[-1] == way
            if 'planted at %s.' % way not in caplog.text:
                hidden.append(way)
    assert not hidden, 'The log does not show an error at these lines.'
    lines = {way.split(' from ')[0] for way in planted}
    assert len(lines) >= 243, (len(lines), len(planted))  # all that there are today; a change that shortens the program lowers it


@pytest.mark.parametrize('event', [ValueError('cannot be read'), 'no JSON', 'null', '[]', '{}'], ids=str)
async def test_core_gets_the_error_of_the_listener_too(services, caplog, event):
    """An event that cannot be read. The test above plants errors only after that."""
    ResponseService(services)
    caplog.set_level(LOG_LEVEL)
    with pytest.raises(Exception) as error:
        await handle_link_completed(SimpleNamespace(recv=AsyncMock(side_effect=[event])), '/link/completed', services)
    assert [record for record in caplog.records if record.exc_info and record.exc_info[1] is error.value]


@pytest.mark.xfail(strict=True, reason='The plugin takes the parts of the result file (stdout, stderr, exit_code) for the events')
async def test_each_event_of_elasticsearch_gets_a_link(services):
    await _prepare_shipped_adversary(services)
    asked, *found = await _respond_to_elasticsearch(services)
    assert len(found) == 2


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


SYSMON_CHILDREN = '''
Message : Process Create:
          ProcessGuid: {child-1}
          ProcessId: 101
          ParentProcessGuid: {parent}
          ParentProcessId: 100

Message : Process Create:
          ProcessGuid: {child-2}
          ProcessId: 102
          ParentProcessGuid: {parent}
          ParentProcessId: 100
'''


async def test_every_child_process_is_added_to_the_process_tree(services):
    mappers = [ParserConfig(source='host.process.guid', edge='has_childprocess_id', target='host.process.id'),
               ParserConfig(source='host.process.guid', edge='has_childprocess_guid', target='host.process.guid')]
    parser = Parser(dict(mappers=mappers, used_facts=[Fact('host.process.guid', 'parent')], source_facts=[]))
    link = SimpleNamespace(host='host-1', relationships=parser.parse(SYSMON_CHILDREN))
    tree = ProcessTree('host-1')
    await tree.add_processnode('parent', 100, link)
    await services['data_svc'].apply('processtrees')
    await services['data_svc'].store(tree)

    assert await ResponseService(services).process_child_process_links([link], {'parent'}) == ['child-1', 'child-2']
    assert tree.guid_to_processnode_map['parent'].child_guids == ['child-1', 'child-2']
    assert await tree.find_original_processes_by_pid(101) == [100]
    assert await tree.find_original_processes_by_pid(102) == [100]
