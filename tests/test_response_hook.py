"""Turning the plugin off gives core its settings back.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import glob
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response import hook

CORE_CONF = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', 'conf', '*.yml'))
AT_LEAST = 30  # settings that core ships; the rest of its files may differ per installation


@pytest.fixture
def core_settings(monkeypatch):
    """The settings that core ships, one section per file. Returns what they are at the moment of the call."""
    sections = {os.path.splitext(os.path.basename(path))[0]: BaseWorld.strip_yml(path)[0] for path in glob.glob(CORE_CONF)}
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(sections))
    assert sum(map(len, sections.values())) >= AT_LEAST

    def read():
        # The order of the agents means nothing, and the plugin's own section is not core's
        return {(section, name): sorted(value) if isinstance(value, list) else copy.deepcopy(value)
                for section in sections for name, value in BaseWorld._app_configuration[section].items()}
    return read


@pytest.fixture
def services(monkeypatch):
    monkeypatch.setattr(BaseService, '_services', {})
    adversary = SimpleNamespace(adversary_id='any', atomic_ordering=[])
    return dict(app_svc=MagicMock(), auth_svc=MagicMock(), rest_svc=MagicMock(), event_svc=MagicMock(observe_event=AsyncMock()),
                data_svc=MagicMock(apply=AsyncMock(), locate=AsyncMock(return_value=[adversary])))


async def start(services):
    await hook.enable(services)
    await hook.expansion(dict(services, **BaseService.get_services()))


class TestSettingsOfCore:

    async def test_are_the_same_after_off(self, core_settings, services):
        """Every setting of core, whatever the plugin does to it at its start."""
        before = core_settings()
        for _ in range(2):
            await start(services)
            await hook.destroy(services)
            assert core_settings() == before

    async def test_are_the_same_after_a_start_that_stopped_half_way(self, core_settings, services):
        before = core_settings()
        services['app_svc'].application.router.add_route.side_effect = ValueError('taken')
        with pytest.raises(ValueError):
            await start(services)
        await hook.destroy(services)
        assert core_settings() == before

    async def test_agent_is_offered_only_while_the_plugin_is_on(self, core_settings, services):
        def offered():
            return BaseWorld.get_config(name='agents', prop='deployments').count(hook.ELASTICAT_ABILITY)
        await start(services)
        assert offered() == 1
        await hook.destroy(services)
        assert offered() == 0
        await start(services)
        assert offered() == 1

    @pytest.mark.parametrize('agents', [None, []])
    async def test_off_copes_with_an_empty_list_of_agents(self, core_settings, services, agents):
        BaseWorld._app_configuration['agents']['deployments'] = agents
        await hook.destroy(services)
        assert not BaseWorld.get_config(name='agents', prop='deployments')
