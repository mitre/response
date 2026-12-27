"""The plugin's response operations hold blue agents only.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import os
import pickle
from types import SimpleNamespace

import pytest

from app.objects.c_adversary import Adversary
from app.objects.c_agent import Agent
from app.objects.c_objective import Objective
from app.objects.c_planner import Planner
from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_parserconfig import ParserConfig
from app.service.contact_svc import ContactService
from app.service.data_svc import DataService
from app.service.rest_svc import RestService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response.app.c_processtree import ProcessTree
from plugins.response.app.parsers.processguids import Parser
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
    await data_svc.store(Objective(id='default-objective', name='default'))
    adversary_id = BaseWorld.get_config(prop='adversary', name='response')
    await data_svc.load_yaml_file(Adversary, os.path.join(ADVERSARIES_DIR, '%s.yml' % adversary_id),
                                  BaseWorld.Access.BLUE)
    return BaseService.get_services()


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

    assert await ResponseService(services).process_child_process_links([link]) == ['child-1', 'child-2']
    assert tree.guid_to_processnode_map['parent'].child_guids == ['child-1', 'child-2']
    assert await tree.find_original_processes_by_pid(101) == [100]
    assert await tree.find_original_processes_by_pid(102) == [100]
