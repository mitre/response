"""A value that an agent reports stays one value in the command that it goes into.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import glob
import os
import string
import subprocess
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.objects.c_agent import Agent
from app.objects.c_obfuscator import Obfuscator
from app.objects.secondclass.c_fact import Fact
from app.service.data_svc import DataService
from app.service.knowledge_svc import KnowledgeService
from app.service.rest_svc import RestService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ABILITY_FILES = glob.glob(os.path.join(PLUGIN_DIR, 'data', 'abilities', '**', '*.yml'), recursive=True)
CRON_ABILITY = '32e563bb-ba06-4bcc-b817-fc2c434c0b66'


@pytest.fixture
async def services(monkeypatch):
    monkeypatch.setattr(BaseWorld, '_app_configuration', copy.deepcopy(BaseWorld._app_configuration))
    monkeypatch.setattr(BaseService, '_services', dict(BaseService._services))
    BaseWorld.apply_config('main', {'app.contact.http': 'http://127.0.0.1:8888'})
    data_svc = DataService()
    RestService()
    KnowledgeService()
    data_svc.add_service('event_svc', MagicMock(fire_event=AsyncMock()))
    await data_svc.store(Obfuscator(name='plain-text', description='', module='app.obfuscators.plain_text'))
    for filename in ABILITY_FILES:
        await data_svc.load_ability_file(filename, BaseWorld.Access.BLUE)
    return BaseService.get_services()


CRONTAB = '''#!/bin/sh
case "$3" in -l) cat "$CRON_JOBS" ;; *) cp "$3" "$CRON_JOBS" ;; esac
'''


@pytest.mark.parametrize('platform', ['linux', 'darwin'])
async def test_a_cron_job_is_removed_whatever_its_text(services, tmp_path, platform):
    """The real command of the ability in a real shell, with a crontab that is only a file. Every other job stays."""
    jobs = ['* * * * * a%sb' % character for character in string.punctuation] + ['* * * * * a\\%sb' % character for character in string.punctuation] + \
           ['* * * * * "a" \'b\' $c', '0 5 * * 1 x$', '@daily [ -x a ] && (b; c) | d > /dev/null 2>&1']
    crontab, saved = tmp_path / 'crontab', tmp_path / 'jobs'
    crontab.write_text(CRONTAB)
    crontab.chmod(0o755)
    agent = await services['data_svc'].store(Agent(paw='bluepaw', group='blue', platform=platform, executors=['sh']))
    env = dict(os.environ, HOME=str(tmp_path), PATH=os.pathsep.join([str(tmp_path), os.environ['PATH']]), CRON_JOBS=str(saved))
    for job in jobs:
        saved.write_text('\n'.join(jobs) + '\n')
        link, = await services['rest_svc'].task_agent_with_ability(agent.paw, CRON_ABILITY, 'plain-text',
                                                                   [Fact('host.user.name', 'someone'), Fact('host.new.cronjob', job)])
        result = subprocess.run(['sh', '-c', BaseWorld.decode_bytes(link.command)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
        assert saved.read_text().splitlines() == [other for other in jobs if other != job], (job, result.stderr)
