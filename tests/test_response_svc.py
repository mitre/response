from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

try:
    from plugins.response.app import response_svc
except ImportError as error:
    pytest.fail('These tests need the Caldera server code and its packages, and they must be started from the Caldera root, e.g. '
                '"python -m pytest plugins/response/tests". Import error: %s' % error, pytrace=False)


def step(step_id, **values):
    """A step object of the adversary profile, and the way Adversary.steps shows it."""
    values = {platform: [dict(trait=trait, value=value) for trait, value in facts.items()] for platform, facts in values.items()}
    return (dict(ability_id='ab1', metadata=dict(step_id=step_id, executor_facts=values)),
            SimpleNamespace(step_id=step_id, ability_id='ab1', values=values))


def plain(ability_id):
    return ability_id, SimpleNamespace(step_id=None, ability_id=ability_id, values={})


@pytest.fixture
def run_adversary():
    """Run an adversary against a process and return the ability, the facts and the link of every task the agent got."""
    async def _run_adversary(steps, platform='linux', child_process_ability=None):
        tasks = []

        async def task_agent_with_ability(paw, ability_id, obfuscator, facts):
            link = MagicMock(facts=[], relationships=[], step_id=None, step_facts={}, can_ignore=lambda: False)
            tasks.append((ability_id, {fact.trait: fact.value for fact in facts}, link))
            return [link]

        services = dict(data_svc=MagicMock(), rest_svc=MagicMock(task_agent_with_ability=task_agent_with_ability))
        services['data_svc'].locate = AsyncMock(return_value=[])
        svc = response_svc.ResponseService(services)
        svc.adversary = MagicMock(atomic_ordering=[entry for entry, _ in steps], steps=[shown for _, shown in steps])
        svc.child_process_ability_id = child_process_ability
        svc.apply_adversary_config = AsyncMock()
        svc.save_to_operation = AsyncMock()
        svc.get_config = MagicMock(return_value=1)
        await svc.refresh_blue_agents_abilities()
        await svc.run_abilities_on_agent(MagicMock(platform=platform), '1', '42', 'visible')
        return tasks
    return _run_adversary


class TestResponseAdversarySteps:
    DEFAULTS = {'host.process.id': '42', 'sysmon.time.range': 600000}

    @pytest.mark.asyncio
    async def test_plain_ids_run_once(self, run_adversary):
        tasks = await run_adversary([plain('ab1'), plain('ab2'), plain('ab1')])
        assert [task[:2] for task in tasks] == [('ab1', self.DEFAULTS), ('ab2', self.DEFAULTS)]

    @pytest.mark.asyncio
    async def test_value_of_the_step_wins_for_that_step_only(self, run_adversary):
        tasks = await run_adversary([step('s1', linux={'host.process.id': '7', 'file.path': '/a'}), plain('ab2')])
        assert [task[:2] for task in tasks] == [('ab1', {**self.DEFAULTS, 'host.process.id': '7', 'file.path': '/a'}),
                                                ('ab2', self.DEFAULTS)]

    @pytest.mark.asyncio
    async def test_one_ability_twice(self, run_adversary):
        tasks = await run_adversary([step('s1', linux={'file.path': '/a'}), step('s2', linux={'file.path': '/b'})])
        assert [facts['file.path'] for _, facts, _ in tasks] == ['/a', '/b']
        assert [link.step_id for _, _, link in tasks] == ['s1', 's2']
        assert [link.step_facts['file.path'].value for _, _, link in tasks] == ['/a', '/b']

    @pytest.mark.asyncio
    async def test_value_for_another_platform_is_not_replaced_by_a_default(self, run_adversary):
        tasks = await run_adversary([step('s1', windows={'host.process.id': '7'})])
        assert [task[:2] for task in tasks] == [('ab1', {'sysmon.time.range': 600000})]

    @pytest.mark.asyncio
    async def test_child_process_ability_uses_the_values_of_the_step(self, run_adversary):
        tasks = await run_adversary([step('s1', linux={'sysmon.time.range': '5'})], child_process_ability='ab1')
        assert [task[:2] for task in tasks] == [('ab1', {'host.process.guid': None, 'sysmon.time.range': '5'})]
