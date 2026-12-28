import asyncio
import glob
import json
import re
import uuid
import yaml

from aiohttp import web
from copy import deepcopy

from app.api.v2.responses import JsonHttpBadRequest, JsonHttpForbidden, JsonHttpNotFound
from app.objects.secondclass.c_fact import Fact
from app.objects.c_adversary import DEFAULT_OBJECTIVE_ID
from app.objects.c_operation import Operation
from app.objects.c_source import Source
from app.objects.secondclass.c_result import Result
from app.utility.base_planning_svc import BasePlanningService
from app.utility.base_service import BaseService
from plugins.response.app.agent_values import PROCESS_ID_TRAIT, TIME_RANGE_TRAIT, get_traits_from_user, has_form, puts_back
from plugins.response.app.c_processtree import ProcessTree
from plugins.response.app.requirements import reported_by_agent

ABILITY_FILES = 'plugins/response/data/abilities/**/*.yml'
HOSTS_ABILITY = '2ca64acd-dc12-4cc8-b78a-6a182508a50b'  # its clean-up puts a backup back
DEFAULT_SEARCH_TIME_RANGE = 600000  # in milliseconds, for a configuration without a valid search_time_range_msecs


async def process_elasticsearch_result(data, services):
    operation = await services.get('app_svc').find_op_with_link(data['link_id'])
    if hasattr(operation, 'chain'):
        link = next(filter(lambda l: l.id == data['link_id'], operation.chain))
        if link.executor.name == 'elasticsearch':
            await services.get('response_svc').process_elasticsearch_results(operation, link)


async def handle_link_completed(socket, path, services):
    """Core shows an error of a listener only at DEBUG level. An error ends the response, so it is written in the log here."""
    link_id = None
    try:
        data = json.loads(await socket.recv())
        link_id = data['link_id']
        return await respond_to_link(data, services)
    except Exception:
        services.get('response_svc').log.exception('The automatic response to command %s ended early', link_id)
        raise


async def respond_to_link(data, services):
    """React to a finished command of a red agent: let the blue agents on its computer look into the process that it reported.

    Results of an Elasticsearch command are stored first, whoever ran it. A process ID that is not a whole number is logged and left.

    :param data: the event of core, with `link_id`, `pid`, `access` and the shown `agent`
    :param services: all services by name
    """
    paw = data['agent']['paw']
    data_svc = services.get('data_svc')

    await process_elasticsearch_result(data, services)

    agent = await data_svc.locate('agents', match=dict(paw=paw, access=data_svc.Access.RED))
    if agent:
        pid = str(data['pid']).strip()
        if not has_form(PROCESS_ID_TRAIT, pid):
            services.get('response_svc').log.warning('No automatic response to command %s: what agent %s reported as its process ID '
                                                     'is not a whole number', data['link_id'], paw)
            return
        op_type = 'hidden' if BaseService.Access(data.get('access')) == BaseService.Access.HIDDEN else 'visible'
        return await services.get('response_svc').respond_to_pid(pid, agent[0], op_type)


class ResponseService(BaseService):
    """Runs the abilities of a blue adversary when a red agent has run a command, and collects what they find in an operation of the blue team.

    The hook of the plugin creates it. It also answers the API requests of the Response page.
    """

    def __init__(self, services):
        """Take the authentication, data and rest service from services, a mapping of name to service. Registers itself as response_svc."""
        self.log = self.add_service('response_svc', self)
        self.auth_svc = services.get('auth_svc')
        self.data_svc = services.get('data_svc')
        self.rest_svc = services.get('rest_svc')
        self.agents = []
        self.adversary = None
        self.child_process_ability_id = None
        self.collect_guid_ability_id = None
        self.abilities = []
        self.search_time_range = DEFAULT_SEARCH_TIME_RANGE
        self.ops = dict()

    async def update_responder(self, request):
        """Answer a request that chooses the adversary of the automatic response. The choice goes into the settings file of this plugin.

        :param request: request with `adversary_id` in its JSON body
        :return: JSON response with the text `complete`
        :raises JsonHttpForbidden: the caller is not of the blue team
        :raises JsonHttpBadRequest: the body has no `adversary_id`
        :raises JsonHttpNotFound: there is no such adversary that the caller may access
        """
        access = await self._get_access(request)
        if self.Access.BLUE not in access['access']:  # the agents that respond are those of the blue team
            raise JsonHttpForbidden('Only the blue team can choose the adversary of the automatic response')
        try:
            adversary_id = (await request.json())['adversary_id']
        except (ValueError, LookupError, TypeError):
            raise JsonHttpBadRequest('The request needs `adversary_id`')
        if not await self.data_svc.locate('adversaries', match=dict(adversary_id=adversary_id, **access)):
            raise JsonHttpNotFound('Adversary does not exist')
        self.set_config(name='response', prop='adversary', value=adversary_id)
        await self.apply_adversary_config()
        await self._save_configurations()
        return web.json_response('complete')

    async def response_adversaries(self, request):
        """Answer a request for the adversaries of this plugin that the caller may access.

        :param request: request of a signed-in user or with an API key
        :return: JSON response with `adversaries`, each with its ID and name, and `auto_response`, the ID of the chosen one or null
        """
        access = await self._get_access(request)
        adversaries = [a for a in await self.data_svc.locate('adversaries', match=access) if await a.which_plugin() == 'response']
        await self.apply_adversary_config()
        adversaries = [dict(adversary_id=adv.adversary_id, name=adv.name) for adv in adversaries]
        res = dict(adversaries=adversaries, auto_response=self.adversary.adversary_id if self.adversary and self.adversary.match(access) else None)
        return web.json_response(res)

    async def response_abilities(self, request):
        """Answer a request for the abilities of this plugin that the caller may access, with a JSON list of their IDs and names.

        :param request: request of a signed-in user or with an API key
        """
        abilities = [a for a in await self.data_svc.locate('abilities', match=await self._get_access(request)) if await a.which_plugin() == 'response']
        await self.apply_adversary_config()
        res = []
        for ability in abilities:
            res.append(dict(ability_id=ability.ability_id, name=ability.name))
        return web.json_response(res)

    async def response_processtrees(self, request):
        """List the process trees that the caller's access matches, with `?host=` only those of this computer."""
        match = await self._get_access(request)
        if 'host' in request.query:
            match['host'] = request.query['host']
        return web.json_response([tree.display for tree in await self.data_svc.locate('processtrees', match=match)])

    async def _get_access(self, request):
        """Return the access of the caller of a request as a search criterion for data_svc.locate()."""
        return dict(access=tuple(await self.auth_svc.get_permissions(request)))

    @staticmethod
    async def register_handler(event_svc):
        await event_svc.observe_event(handle_link_completed, exchange='link', queue='completed')

    async def respond_to_pid(self, pid, red_agent, op_type):
        """Run the abilities of the response for one process, on each blue agent that is on the computer of the red agent.

        The operation for op_type is created if there is none or if it has ended. Nothing happens if no blue agent is there.

        :param pid: process ID that the red agent reported for its command, as text
        :param red_agent: Agent that ran the command
        :param op_type: `visible` or `hidden`, as the operation of the red agent was; the two kinds go into operations of their own
        """
        available_agents = await self.get_available_agents(red_agent)
        if not available_agents:
            return
        if not self.abilities:
            self.log.info('No automatic response: the adversary %s has no abilities', self.adversary.adversary_id)

        if op_type not in self.ops or await self.ops[op_type].is_finished():
            source = await self.create_fact_source()
            await self.create_operation(source=source, op_type=op_type)

        total_facts = []
        total_links = []

        for blue_agent in available_agents:
            agent_facts, agent_links = await self.run_abilities_on_agent(blue_agent, str(red_agent.pid), pid, op_type)
            total_facts.extend(agent_facts)
            total_links.extend(agent_links)

    async def process_elasticsearch_results(self, operation, link):
        file_svc = self.get_service('file_svc')
        contact_svc = self.get_service('contact_svc')
        link_output = BaseService.decode_bytes(file_svc.read_result_file(link.id))
        loaded_output = json.loads(link_output)
        for result in loaded_output:

            # Add link
            new_link = deepcopy(link)
            new_link.facts = []
            new_link.relationships = []
            new_link.apply_id(new_link.host)
            operation.chain.append(new_link)
            await self.data_svc.store(operation)

            # Add result for new link
            new_result = Result(
                id=new_link.id,
                output=BaseService.encode_string(json.dumps(result, indent=4)),
                pid=str(link.pid),
                status=str(link.status)
            )
            await contact_svc._save(new_result)

    async def renew_saved_commands(self) -> None:
        """Call it before a saved operation goes on. An earlier version made commands that can lose files when they put a backup back.
        One that no agent has got yet is taken out of its operation, and the planner makes it again. The clean-up of the hosts file gets
        its present text, also for a step that has run already."""
        abilities = await self._read_abilities()
        for ability in abilities.values():
            if any(puts_back(executor.command) for executor in ability.executors) and \
                    reported_by_agent.__name__ not in [requirement.module for requirement in ability.requirements]:
                self.log.warning('The ability %s (%s) is not the one of this version. It may lose files when it puts a backup back.',
                                 ability.name, ability.ability_id)
        for operation in await self.data_svc.locate('operations', match=dict(finish=None)):
            for links in (operation.chain, operation.potential_links):
                outdated = [link for link in links if self._is_outdated_restore(link, abilities)]
                for link in outdated:
                    link.status = link.states['DISCARD']  # a planner may wait for it
                    self.log.info('Took command %s out of operation %s, because an earlier version made it. The operation makes it again, '
                                  'unless a user had added it.', link.id, operation.name)
                links[:] = [link for link in links if not any(link is other for other in outdated)]
            for link in operation.chain:
                self._renew_clean_up_of_hosts(link, abilities)
        for agent in await self.data_svc.locate('agents'):
            for link in agent.links:
                if self._is_outdated_restore(link, abilities):
                    link.status = link.states['DISCARD']
                    self.log.warning('Agent %s does not get command %s, because an earlier version made it. Give it the command again.', agent.paw, link.id)

    async def renew_requirements(self) -> None:
        """Call it when the abilities are loaded. Core keeps the requirements of an ability that is in its saved state."""
        for ability_id, ability in (await self._read_abilities()).items():
            for stored in await self.data_svc.locate('abilities', match=dict(ability_id=ability_id)):
                stored.requirements = ability.requirements

    async def _read_abilities(self):
        """The abilities as the files of this plugin have them now."""
        return {ability.ability_id: ability for filename in glob.glob(ABILITY_FILES, recursive=True)
                for ability in await self.data_svc.read_ability_file(filename, self.Access.BLUE)}

    @staticmethod
    def _is_open(link):
        """True if no agent has got the command of the link yet, and it waits for one or for an approval."""
        return not link.collect and link.status in (link.states['EXECUTE'], link.states['PAUSE'])

    def _is_outdated_restore(self, link, abilities):
        """True if a waiting command puts a backup back and is not one that its ability has now. A clean-up command does not count.

        :param link: Link with the command
        :param abilities: abilities of this plugin by ID, as its files have them now
        """
        ability = abilities.get(link.ability.ability_id)
        return bool(ability) and not link.cleanup and self._is_open(link) and puts_back(link.executor.command) and \
            link.executor.command not in [executor.command for executor in ability.executors]

    def _renew_clean_up_of_hosts(self, link, abilities):
        """Give a link of the ability for the hosts file the clean-up of the present version; other links stay as they are.

        :param link: Link of a saved operation; if it is a waiting clean-up command itself, its command is replaced too
        :param abilities: abilities of this plugin by ID, as its files have them now
        """
        if link.ability.ability_id != HOSTS_ABILITY:
            return
        for executor in abilities[HOSTS_ABILITY].executors:
            if (executor.name, executor.platform) == (link.executor.name, link.executor.platform):
                link.executor.cleanup = list(executor.cleanup)
                if link.cleanup and self._is_open(link):
                    link.command = self.encode_string(self.decode_bytes(self.encode_string(executor.cleanup[0])))

    async def get_available_agents(self, agent_to_match):
        await self.refresh_blue_agents_abilities()
        if not self.adversary:
            return []
        available_agents = [a for a in self.agents if a.host == agent_to_match.host]

        if not available_agents:
            self.log.debug('No available blue agents to respond to red action')
            return []

        return available_agents

    async def refresh_blue_agents_abilities(self):
        """Read again which blue agents there are, and which steps the chosen adversary has. There are none if that adversary does not exist.

        A step is an ability ID, each once, or a step object for all of them if the profile has steps with their own values.
        """
        self.agents = await self.data_svc.locate('agents', match=dict(access=self.Access.BLUE))
        await self.apply_adversary_config()
        self.abilities = []
        if not self.adversary:
            return
        if any(isinstance(step, dict) for step in self.adversary.atomic_ordering):
            self.abilities = self.adversary.steps
            return
        for a in self.adversary.atomic_ordering:
            if a not in self.abilities:
                self.abilities.append(a)

    async def run_abilities_on_agent(self, blue_agent, red_agent_pid, original_pid, op_type):
        """Run each step of the response on one blue agent, one after the other. Later steps can use what earlier ones have found.

        :param blue_agent: Agent that runs the steps
        :param red_agent_pid: process ID of the red agent, as text
        :param original_pid: process ID of the command that the red agent has run, as text
        :param op_type: `visible` or `hidden`, the operation that gets the commands
        :return: list of facts, with the two that the response starts with, and list of links
        """
        facts = [Fact(trait='host.process.id', value=original_pid),
                 Fact(trait=TIME_RANGE_TRAIT, value=self.search_time_range)]
        links = []
        relationships = []
        for step in self.abilities:
            ability_id = getattr(step, 'ability_id', step)
            if ability_id == self.child_process_ability_id:
                depth = self.get_config(prop='child_process_recursion_depth', name='response')
                if not depth:
                    depth = 5
                ability_facts, ability_links, ability_relationships = \
                    await self.find_child_processes(blue_agent, step, original_pid, relationships, op_type, depth)
            else:
                ability_facts, ability_links, ability_relationships = \
                    await self.run_ability_on_agent(blue_agent, red_agent_pid, step, facts, original_pid,
                                                    relationships, op_type)
                if ability_id == self.collect_guid_ability_id:
                    for link in ability_links:
                        await self.add_link_to_process_tree(link, *await self.get_info_from_top_level_process_link(link))
            links.extend(ability_links)
            facts.extend(ability_facts)
            relationships.extend(ability_relationships)
        return facts, links

    async def task_agent_with_step(self, agent, step, facts):
        """
        Task an agent with one step of the adversary: an ability ID, or a step object with its own values.
        Those values replace the facts with the same trait. A trait that the step sets only for other
        platforms gets no value, so that the agent does not run the ability with a value the step did not ask for.
        A fact without a value, such as the GUID of a process that nobody has found, is left out: a command with it would
        look for "None". So is one that does not have the form of its trait, and one that the ability takes only from the user.
        If no command comes out of it, the log says why.
        """
        ability_id, step_facts = getattr(step, 'ability_id', step), {}
        abilities = await self.data_svc.locate('abilities', match=dict(ability_id=ability_id))
        from_user = set().union(*(get_traits_from_user(ability) for ability in abilities))
        facts = [fact for fact in facts if has_form(fact.trait, fact.value) and fact.trait not in from_user]
        if not isinstance(step, str):
            step_facts = {v['trait']: None for values in step.values.values() for v in values}
            step_facts.update({v['trait']: Fact(trait=v['trait'], value=v['value']) for v in step.values.get(agent.platform, [])})
            facts = [fact for fact in step_facts.values() if fact] + [fact for fact in facts if fact.trait not in step_facts]
        facts = [fact for fact in facts if fact.value is not None]
        links = await self.rest_svc.task_agent_with_ability(paw=agent.paw, ability_id=ability_id,
                                                            obfuscator='plain-text', facts=facts)
        if not links:
            self._log_no_command(agent, ability_id, await self._get_no_command_reason(agent, ability_id, step_facts, facts))
        if not isinstance(step, str):
            for link in links:
                # The report finds the step by its ID, and a value of the step is not stored as a found fact.
                link.step_id, link.step_facts = step.step_id, step_facts
        return links

    def _log_no_command(self, agent, ability_id, reason):
        """Write in the log why agent gets no command for the ability with the ID ability_id. reason is the end of the line."""
        self.log.info('No command for ability %s on agent %s: %s', ability_id, agent.paw, reason)

    async def _get_no_command_reason(self, agent, ability_id, step_facts, facts):
        """Go through what core needs to make a command, in the same order, and tell what is not there."""
        if not await self.data_svc.locate('agents', match=dict(paw=agent.paw)):
            return 'the agent no longer exists'
        abilities = await self.data_svc.locate('abilities', match=dict(ability_id=ability_id))
        if not abilities:
            return 'the ability does not exist'
        if not agent.privileged_to_run(abilities[0]):
            return 'the ability needs the privilege %s' % abilities[0].privilege
        executors = abilities[0].find_executors(agent.executors, agent.platform)
        if not executors:
            return 'the ability has no command for %s with the executors %s' % (agent.platform, list(agent.executors))
        known = [fact.trait for fact in facts]
        missing = [self._get_traits(agent, executor).difference(known) for executor in executors]
        if not all(missing):
            return 'its command could not be built with the given values'
        missing = set().union(*missing)
        only_elsewhere = sorted(missing.intersection(step_facts))
        if only_elsewhere:
            return 'the step has no value for %s on %s, only for other platforms' % (', '.join(only_elsewhere), agent.platform)
        return 'there is no value for %s' % ', '.join(sorted(missing))

    def _get_traits(self, agent, executor):
        """Get the traits that the command of an executor needs a value for."""
        command = agent.replace(agent.encode_string(executor.test), file_svc=self.get_service('file_svc'))
        return set(variable.split('[')[0] for variable in re.findall(BasePlanningService.re_variable, command))

    async def find_child_processes(self, blue_agent, step, original_pid, relationships, op_type, depth=5):
        """Search for the children of a process, then for their children, and so on. Each process that is found goes into the process tree.

        :param blue_agent: Agent that runs the search
        :param step: ability ID or step object of the search for child processes
        :param original_pid: process ID to start from, as text
        :param relationships: relationships found so far; one of them has the GUID of the first process
        :param op_type: `visible` or `hidden`, the operation that gets the commands
        :param depth: number of generations to search
        :return: lists of the facts, the links and the relationships of the search
        """
        process_tree_links = []
        ability_facts = []
        ability_relationships = []
        parent_guids = [await self._get_original_guid(original_pid, relationships)]
        found = set(parent_guids)
        child_guids = []
        count = 1
        if depth < 1:
            self._log_no_command(blue_agent, getattr(step, 'ability_id', step),
                                 'child_process_recursion_depth is %s in the configuration of this plugin' % depth)
        while parent_guids and count <= depth:
            for pguid in parent_guids:
                facts = [Fact(trait='host.process.guid', value=pguid),
                         Fact(trait=TIME_RANGE_TRAIT, value=self.search_time_range)]
                links = await self.task_agent_with_step(blue_agent, step, facts)
                await self.save_to_operation(links, op_type)
                await self.wait_for_link_completion(links, blue_agent)
                for link in links:
                    ability_facts.extend(link.facts)
                    ability_relationships.extend(link.relationships)
                    link.pin = int(original_pid)
                child_guids.extend(await self.process_child_process_links(links, found))
                process_tree_links.extend(links)
            parent_guids = child_guids
            child_guids = []
            count += 1
        return ability_facts, process_tree_links, ability_relationships

    async def process_child_process_links(self, links, found):
        """Put each child process in the process tree and return their GUIDs. A process that the search has found before is left
        out, so that the agent is asked once for the children of each process."""
        child_guids = []
        for link in links:
            for pid, guid, parent_guid in await self.get_info_from_child_process_link(link):
                if guid not in found:
                    found.add(guid)
                    child_guids.append(guid)
                    await self.add_link_to_process_tree(link, pid, guid, parent_guid)
        return child_guids

    async def add_link_to_process_tree(self, link, pid, guid, parent_guid):
        """Put a process in the process tree of the computer that the link ran on. The tree is created if there is none.

        :param link: Link whose command has found the process
        :param pid: process ID, or None if it is not known
        :param guid: GUID of the process, under which the tree keeps it
        :param parent_guid: GUID of the parent, or None for a process at the top
        :raises KeyError: the parent is not in the tree
        """
        processtree = await self.data_svc.locate('processtrees', match=dict(host=link.host))
        if not processtree:
            processtree = ProcessTree(link.host)
            await self.data_svc.store(processtree)
        else:
            # we expect only 1 processtree per host
            processtree = processtree[0]
        await processtree.add_processnode(guid, pid, link, parent_guid)

    @staticmethod
    async def get_info_from_top_level_process_link(link):
        parent_guid = None
        pid = None
        guid = None
        for rel in link.relationships:
            if rel.source.trait == 'host.process.id' and rel.edge == 'has_guid' and \
                    rel.target and rel.target.trait == 'host.process.guid':
                pid = int(rel.source.value.strip())
                guid = rel.target.value
        return pid, guid, parent_guid

    @staticmethod
    async def get_info_from_child_process_link(link):
        """Get the PID, the GUID and the parent GUID of each child process that a command has found. All have the parent that the
        command asked for. The PIDs and the GUIDs are in relationships of their own, in the same order. When one is missing,
        nobody knows which PID belongs to which GUID."""
        children = [rel for rel in link.relationships if rel.source.trait == 'host.process.guid' and rel.target and
                    (rel.edge, rel.target.trait) in (('has_childprocess_id', 'host.process.id'), ('has_childprocess_guid', 'host.process.guid'))]
        pids = [int(rel.target.value.strip()) for rel in children if rel.edge == 'has_childprocess_id']
        guids = [rel.target.value for rel in children if rel.edge == 'has_childprocess_guid']
        if len(pids) != len(guids):
            pids = [None] * len(guids)
        return [(pid, guid, children[0].source.value) for pid, guid in zip(pids, guids)]

    async def run_ability_on_agent(self, blue_agent, red_agent_pid, step, agent_facts, original_pid, relationships, op_type):
        """Run one step of the response on a blue agent, wait for it, and pick the facts that belong to the process in question.

        :param blue_agent: Agent that runs the step
        :param red_agent_pid: process ID of the red agent, as text
        :param step: ability ID or step object
        :param agent_facts: facts that the command can use
        :param original_pid: process ID of the command that the red agent has run, as text
        :param relationships: relationships that earlier steps have found
        :param op_type: `visible` or `hidden`, the operation that gets the commands
        :return: lists of the facts, the links and the relationships; the first fact of each link is left out of the facts
        """
        links = await self.task_agent_with_step(blue_agent, step, agent_facts)
        await self.save_to_operation(links, op_type)
        await self.wait_for_link_completion(links, blue_agent)
        ability_facts = []
        ability_relationships = []
        for link in links:
            ability_relationships.extend(link.relationships)
            link.pin = int(original_pid)
            unique_facts = link.facts[1:]
            ability_facts.extend(self._filter_ability_facts(unique_facts, relationships + ability_relationships,
                                                            red_agent_pid, original_pid))
        return ability_facts, links, ability_relationships

    async def wait_for_link_completion(self, links, agent):
        """Wait until each command has run or is not going to run. Without its agent nobody answers: it was deleted, or is
        not trusted any more. An agent that comes back after it was deleted is a new object with the same paw."""
        for link in links:
            while not (link.finish or link.can_ignore()) and \
                    await self.data_svc.locate('agents', match=dict(paw=agent.paw, trusted=True)):
                await asyncio.sleep(3)

    @staticmethod
    async def create_fact_source():
        source_id = str(uuid.uuid4())
        source_name = 'blue-pid-{}'.format(source_id)
        return Source(id=source_id, name=source_name, facts=[])

    async def save_to_operation(self, links, op_type):
        await self.update_operation(links, op_type)
        await self.get_service('data_svc').store(self.ops[op_type])

    async def create_operation(self, source, op_type):
        """Create the running operation that the commands of the response go into, and keep it in ops under op_type.

        :param source: Source of the operation; it is stored too
        :param op_type: `visible` for an operation that the blue team sees, `hidden` for one with hidden access
        """
        planner = (await self.get_service('data_svc').locate('planners', match=dict(name='batch')))[0]
        await self.get_service('data_svc').store(source)
        blue_op_name = self.get_config(prop='op_name', name='response')
        access = self.Access.BLUE if op_type == 'visible' else self.Access.HIDDEN
        # the hidden operation belongs to the blue group, like the agents it starts with
        group = None if op_type == 'visible' else 'blue'
        self.ops[op_type] = Operation(name=blue_op_name, agents=self.agents, adversary=self.adversary,
                                      source=source, access=access, planner=planner, state='running',
                                      auto_close=False, jitter='1/4', group=group)
        # a user can give the default objective another name, its id stays
        obj = await self.get_service('data_svc').locate('objectives', match=dict(id=DEFAULT_OBJECTIVE_ID)) or \
            await self.get_service('data_svc').locate('objectives', match=dict(name='default'))
        self.ops[op_type].objective = deepcopy(obj[0])
        self.ops[op_type].set_start_details()

    async def update_operation(self, links, op_type):
        for link in links:
            link.operation = self.ops[op_type].id
            self.ops[op_type].add_link(link)

    async def apply_adversary_config(self):
        """Take over the settings of this plugin. `adversary` is None if the one that is set does not exist, for example because
        a user has deleted it: then there is no automatic response until the blue team chooses another one."""
        blue_adversary = self.get_config(prop='adversary', name='response')
        adversaries = await self.data_svc.locate('adversaries', match=dict(adversary_id=blue_adversary))
        if not adversaries:
            self.log.warning('No automatic response: the adversary %s that is set for it does not exist', blue_adversary)
        self.adversary = adversaries[0] if adversaries else None
        self.search_time_range = self._get_search_time_range(self.get_config(prop='search_time_range_msecs', name='response'))
        self.child_process_ability_id = self.get_config(prop='child_process_ability', name='response')
        self.collect_guid_ability_id = self.get_config(prop='collect_guid_ability', name='response')

    def _get_search_time_range(self, setting):
        """The commands need a whole number. A user can write the setting in another way, such as 6e5 or 600000.0."""
        try:
            time_range = int(float(setting))
        except (TypeError, ValueError, OverflowError):
            time_range = None
        if not time_range or not has_form(TIME_RANGE_TRAIT, time_range):
            self.log.warning('search_time_range_msecs is %s in the configuration of this plugin and not a number above 0. The search uses %s.',
                             setting, DEFAULT_SEARCH_TIME_RANGE)
            return DEFAULT_SEARCH_TIME_RANGE
        return time_range

    async def _save_configurations(self):
        with open('plugins/response/conf/response.yml', 'w') as config:
            config.write(yaml.dump(self.get_config(name='response')))

    def _filter_ability_facts(self, unique_facts, relationships, red_pid, original_pid):
        ability_facts = []
        for fact in unique_facts:
            if fact.trait == 'host.process.guid':
                if self._is_child_guid(relationships, red_pid, original_pid, fact):
                    ability_facts.append(fact)
            elif fact.trait == 'host.process.parentguid':
                if self._is_red_agent_guid(relationships, red_pid, fact):
                    ability_facts.append(fact)
            else:
                ability_facts.append(fact)
        return ability_facts

    @staticmethod
    def _is_child_guid(relationships, red_pid, original_pid, fact):
        for r in relationships:
            if r.edge == 'has_parentid' and \
                    (r.target.value.strip() == red_pid or r.target.value.strip() == original_pid) \
                    and r.source.value == fact.value:
                return True
        return False

    @staticmethod
    def _is_red_agent_guid(relationships, red_pid, fact):
        """True if a GUID is the last one that was found for the process of the red agent.

        :param relationships: relationships that the commands have found so far
        :param red_pid: process ID of the red agent, as text
        :param fact: Fact with the GUID to compare
        """
        # Empty when another process is the parent: then no command has reported a GUID for the PID of the red agent
        red_guids = [r.target.value for r in relationships if r.source.value.strip() == red_pid]
        return bool(red_guids) and fact.value == red_guids[-1]

    @staticmethod
    async def _get_original_guid(original_pid, relationships):
        source_trait = 'host.process.id'
        edge = 'has_guid'
        target_trait = 'host.process.guid'
        for rel in relationships:
            if rel.source.trait == source_trait and rel.source.value == original_pid and \
                    rel.edge and rel.edge == edge and rel.target and rel.target.trait == target_trait:
                return rel.target.value
        return None
