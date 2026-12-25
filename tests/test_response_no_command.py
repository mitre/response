"""A step of the response adversary gives the agent a command, or the log says why not.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import ast
import copy
import glob
import os
import re
from collections import Counter
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.objects.c_ability import Ability
from app.objects.c_adversary import Adversary
from app.objects.c_agent import Agent
from app.objects.c_obfuscator import Obfuscator
from app.objects.secondclass.c_executor import Executor
from app.objects.secondclass.c_fact import Fact
from app.service.data_svc import DataService
from app.service.knowledge_svc import KnowledgeService
from app.service.rest_svc import RestService
from app.utility.base_planning_svc import BasePlanningService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response.app.agent_values import FORMS
from plugins.response.app.response_svc import ResponseService

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
RESPONSE_CONF = os.path.join(PLUGIN_DIR, 'conf', 'response.yml')
SERVICE = os.path.join(PLUGIN_DIR, 'app', 'response_svc.py')
ABILITY_FILES = glob.glob(os.path.join(PLUGIN_DIR, 'data', 'abilities', '**', '*.yml'), recursive=True)

CORE_CALL = 'task_agent_with_ability'
LOG_CALLS = {'info', 'warning', 'error', 'exception', 'critical'}  # what the server shows by default
LOG_LINE = re.compile(r'No command for ability (\S+) on agent (\S+): (.+)')
NOT_BUILT = 'its command could not be built with the given values'
# Ways past core's call that need no line of their own: (function, condition) and the reason.
EXEMPT = {
    ('respond_to_link', 'agent'): 'only what a red agent ran gets a response',
    ('respond_to_pid', 'not available_agents'): 'no step is involved; get_available_agents writes that the host has no blue agent',
    ('find_child_processes', 'parent_guids and count <= depth'): 'a depth below 1 is logged before the loop, and there is one GUID to begin with',
}


@pytest.fixture
async def services(monkeypatch):
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(BaseWorld._app_configuration))
    monkeypatch.setattr(BaseService, '_services', dict(BaseService._services))
    BaseWorld.apply_config('main', {'app.contact.http': 'http://127.0.0.1:8888'})
    BaseWorld.apply_config('response', BaseWorld.strip_yml(RESPONSE_CONF)[0])
    data_svc = DataService()
    await data_svc.apply('processtrees')
    RestService()
    KnowledgeService()
    data_svc.add_service('event_svc', MagicMock(fire_event=AsyncMock()))
    await data_svc.store(Obfuscator(name='plain-text', description='', module='app.obfuscators.plain_text'))
    return BaseService.get_services()


@pytest.fixture
def respond(services, monkeypatch, caplog):
    """Run an adversary on an agent and return the links the agent got and the lines about steps without a command."""
    monkeypatch.setattr(ResponseService, 'wait_for_link_completion', AsyncMock())
    monkeypatch.setattr(ResponseService, 'save_to_operation', AsyncMock())
    caplog.set_level('INFO')

    async def _respond(agent, *steps):
        adversary = await services['data_svc'].store(Adversary(name='response', atomic_ordering=list(steps)))
        BaseWorld.set_config('response', 'adversary', adversary.adversary_id)
        response_svc = ResponseService(services)
        await response_svc.refresh_blue_agents_abilities()
        caplog.clear()
        await response_svc.run_abilities_on_agent(agent, '1', '42', 'visible')
        lines = [LOG_LINE.fullmatch(record.getMessage()) for record in caplog.records if record.name == 'response_svc']
        assert all(line and line.group(2) == agent.paw for line in lines)
        return agent.links, [(line.group(1), line.group(3)) for line in lines]
    return _respond


def _step(step_id, ability_id, **values):
    values = {platform: [dict(trait=trait, value=value) for trait, value in facts.items()] for platform, facts in values.items()}
    return dict(ability_id=ability_id, metadata=dict(step_id=step_id, executor_facts=values))


def _agent(platform='linux', executors=('sh',), privilege='User'):
    return Agent(paw='bluepaw', group='blue', platform=platform, executors=list(executors), privilege=privilege)


class TestReasons:
    """Each reason, with the ability 'ab1' that needs a process ID and a file path on Linux."""

    @pytest.fixture
    async def agent(self, services):
        await services['data_svc'].store(Ability(ability_id='ab1', name='ab1', privilege='Elevated', executors=[
            Executor(name='sh', platform='linux', command='ls /proc/#{host.process.id} #{file.path[filters(max=1)]} #{paw}')]))
        return await services['data_svc'].store(_agent(privilege='Elevated'))

    async def test_value_for_another_platform_only(self, respond, agent):
        links, lines = await respond(agent, _step('s1', 'ab1', windows={'host.process.id': '7'}, linux={'file.path': '/a'}))
        assert not links
        assert lines == [('ab1', 'the step has no value for host.process.id on linux, only for other platforms')]

    async def test_a_step_with_its_values_has_no_line(self, respond, agent):
        links, lines = await respond(agent, _step('s1', 'ab1', windows={'host.process.id': '7'}, linux={'host.process.id': '8', 'file.path': '/a'}))
        assert [link.step_id for link in links] == ['s1']
        assert not lines

    async def test_no_value(self, respond, agent):
        assert await respond(agent, 'ab1') == ([], [('ab1', 'there is no value for file.path')])

    async def test_no_ability(self, respond, agent):
        assert await respond(agent, 'ab2') == ([], [('ab2', 'the ability does not exist')])

    async def test_no_executor(self, respond, agent):
        agent.executors = ['proc']
        assert await respond(agent, 'ab1') == ([], [('ab1', "the ability has no command for linux with the executors ['proc']")])

    async def test_no_privilege(self, respond, agent):
        agent.privilege = 'User'
        assert await respond(agent, 'ab1') == ([], [('ab1', 'the ability needs the privilege Elevated')])

    async def test_agent_deleted(self, respond, agent, services):
        await services['data_svc'].remove('agents', dict(paw=agent.paw))
        assert await respond(agent, 'ab1') == ([], [('ab1', 'the agent no longer exists')])

    async def test_command_not_built(self, respond, agent, monkeypatch):
        monkeypatch.setattr(BasePlanningService, '_build_single_test_variant', AsyncMock(side_effect=ValueError))
        assert await respond(agent, _step('s1', 'ab1', linux={'file.path': '/a'})) == ([], [('ab1', NOT_BUILT)])

    async def test_no_rounds_for_child_processes(self, respond, agent):
        BaseWorld.set_config('response', 'child_process_ability', 'ab1')
        BaseWorld.set_config('response', 'child_process_recursion_depth', -1)
        assert await respond(agent, 'ab1') == ([], [('ab1', 'child_process_recursion_depth is -1 in the configuration of this plugin')])

    async def test_no_guid_of_the_process(self, respond, agent, services):
        await services['data_svc'].store(Ability(ability_id='ab3', name='ab3', executors=[
            Executor(name='sh', platform='linux', command='children #{host.process.guid}')]))
        BaseWorld.set_config('response', 'child_process_ability', 'ab3')
        assert await respond(agent, 'ab3') == ([], [('ab3', 'there is no value for host.process.guid')])
        links, lines = await respond(agent, _step('s1', 'ab3', linux={'host.process.guid': 'guid-7'}))
        assert [BaseWorld.decode_bytes(link.command) for link in links] == ['children guid-7']
        assert not lines


async def test_a_value_that_is_not_known_is_in_no_command(services, respond):
    """Every ability of the plugin, once without each of the values it needs, once with a value that does not have the form of
    its trait, and as the step for child processes when nobody knows the GUID of the process. The agent gets no command that
    looks for "None"."""
    data_svc = services['data_svc']
    for filename in ABILITY_FILES:
        await data_svc.load_ability_file(filename, BaseWorld.Access.BLUE)
    response_svc, unknown, unfit, children = ResponseService(services), 0, 0, 0
    for ability in await data_svc.locate('abilities'):
        for executor in ability.executors:
            agent = await data_svc.store(_agent(executor.platform, [executor.name], 'Elevated'))
            traits = set(re.findall(r'#{([^}\[]*)', executor.command or ''))
            for missing in traits:
                await response_svc.task_agent_with_step(
                    agent, ability.ability_id, [Fact(trait=trait, value=None if trait == missing else '1') for trait in traits])
                unknown += 1
                if missing in FORMS:
                    assert not await response_svc.task_agent_with_step(
                        agent, ability.ability_id, [Fact(trait=trait, value='1.1\u201d\r1' if trait == missing else '1') for trait in traits])
                    unfit += 1
            if traits:
                BaseWorld.set_config('response', 'child_process_ability', ability.ability_id)
                await respond(agent, ability.ability_id)
                children += 1
            commands = [BaseWorld.decode_bytes(link.command) for link in agent.links]
            assert not [command for command in commands if re.search(r'\bNone\b', command)], ability.ability_id
            await data_svc.remove('agents', dict(paw=agent.paw))
    assert unknown >= 90 and unfit >= 40 and children >= 60, (unknown, unfit, children)


async def test_every_step_gives_a_command_or_a_reason(services, respond):
    """Every ability of the plugin, with and without values of the step, on every kind of agent it is written for."""
    data_svc = services['data_svc']
    for filename in ABILITY_FILES:
        await data_svc.load_ability_file(filename, BaseWorld.Access.BLUE)
    abilities = await data_svc.locate('abilities')
    executors = {(executor.platform, executor.name) for ability in abilities for executor in ability.executors}
    platforms = sorted({platform for platform, _ in executors})

    outcomes, reasons = Counter(), set()
    for platform, executor in sorted(executors) + [(platform, None) for platform in platforms]:
        for privilege in BaseWorld.Privileges:
            agent = await data_svc.store(_agent(platform, [executor] if executor else [], privilege.name))
            steps = []
            for ability in abilities:
                values = {trait: '1' for ex in ability.executors for trait in re.findall(r'#{([^}\[]*)', ex.command or '')}
                other = next(name for name in platforms if name != platform)
                steps += [ability.ability_id,
                          _step('own-' + ability.ability_id, ability.ability_id, **{platform: values}),
                          _step('other-' + ability.ability_id, ability.ability_id, **{other: values})]
            links, lines = await respond(agent, *steps)

            tasked = {(link.step_id, link.ability.ability_id) for link in links}
            without = [step.ability_id for step in Adversary(atomic_ordering=steps).steps if step[:2] not in tasked]
            assert Counter(ability_id for ability_id, _ in lines) == Counter(without)
            outcomes.update(command=len(tasked), reason=len(lines))
            reasons.update(reason for _, reason in lines)
            await data_svc.remove('agents', dict(paw=agent.paw))

    assert NOT_BUILT not in reasons
    assert len(abilities) >= 30 and outcomes['command'] >= 100 and outcomes['reason'] >= 100, outcomes


def _calls(*nodes):
    """Names of the functions and methods that are called anywhere in these nodes."""
    called = [node.func for root in nodes for node in ast.walk(root) if isinstance(node, ast.Call)]
    return {getattr(func, 'attr', getattr(func, 'id', None)) for func in called}


def _callers(functions, names):
    """Names of these functions and of all functions that call them, directly or through each other."""
    names = set(names)
    while True:
        found = {name for name, function in functions.items() if _calls(function) & names} - names
        if not found:
            return names
        names |= found


def _branches(function):
    """Every part of a function that may or may not run: its condition, its statements and the statements that run instead."""
    for node in ast.walk(function):
        if isinstance(node, (ast.If, ast.While, ast.IfExp)):
            body, orelse = ([part] if isinstance(part, ast.AST) else part for part in (node.body, node.orelse))
            yield ast.unparse(node.test), body, orelse
            yield ast.unparse(node.test), orelse, body
        elif isinstance(node, ast.Try):
            for handler in node.handlers:
                yield ast.unparse(handler).splitlines()[0], handler.body, node.body
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            yield ast.unparse(node).splitlines()[0], node.body, []


def _silent_ways_out(source):
    """Find the branches that end a function, or a round of a loop, without tasking the agent and without a line in the log."""
    functions = {node.name: node for node in ast.walk(ast.parse(source)) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    tasking, writing = _callers(functions, {CORE_CALL}), _callers(functions, LOG_CALLS)
    ways = set()
    for name in tasking & set(functions):
        for condition, statements, instead in _branches(functions[name]):
            leaves = any(isinstance(statement, (ast.Return, ast.Continue, ast.Break)) for statement in statements)
            if (leaves or _calls(*instead) & tasking) and not _calls(*statements) & (tasking | writing):
                ways.add((name, condition))
    return ways, tasking & set(functions)


def test_no_silent_way_past_the_call_that_tasks_the_agent():
    with open(SERVICE, encoding='utf-8') as f:
        ways, functions = _silent_ways_out(f.read())
    assert len(functions) >= 6, functions
    assert not ways - set(EXEMPT), 'these ways out need a line in the log'
    assert not set(EXEMPT) - ways, 'these exceptions are no longer needed'
