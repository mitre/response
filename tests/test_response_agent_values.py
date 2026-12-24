"""A value that an agent reports stays one value in the command that it goes into.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import copy
import glob
import json
import os
import re
import string
import subprocess
import uuid
from collections import defaultdict
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.objects.c_agent import Agent
from app.objects.c_obfuscator import Obfuscator
from app.objects.secondclass.c_fact import Fact, escape_ref
from app.objects.secondclass.c_link import Link
from app.service.data_svc import DataService
from app.service.knowledge_svc import KnowledgeService
from app.service.rest_svc import RestService
from app.utility.base_planning_svc import BasePlanningService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response.app.agent_values import FORMS, PROCESS_GUID, WHOLE_NUMBER, has_form

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ABILITY_FILES = glob.glob(os.path.join(PLUGIN_DIR, 'data', 'abilities', '**', '*.yml'), recursive=True)
PARSERS = {'plugins.response.app.parsers.' + os.path.splitext(os.path.basename(path))[0]
           for path in glob.glob(os.path.join(PLUGIN_DIR, 'app', 'parsers', '*.py'))}
CRON_ABILITY = '32e563bb-ba06-4bcc-b817-fc2c434c0b66'
VARIABLE = BasePlanningService.re_variable
END = 'END'
# What a command prints so that the parser finds this value at each place where it looks for one. The code does not tell this.
OUTPUTS = {
    'plugins.response.app.parsers.basic_strip': str,
    'plugins.response.app.parsers.childprocess': 'ProcessId: {0}'.format,
    'plugins.response.app.parsers.ecs_sysmon': lambda value: json.dumps(dict(_id=value, _source={
        **dict.fromkeys(FORMS, value), 'process': dict(entity_id=value, pid=value, name=value, parent=dict(entity_id=value)),
        'winlog': dict(event_id=value, record_id=value), 'user': dict(domain=value, name=value)})),
    'plugins.response.app.parsers.key_value': '{0}>{0}'.format,
    'plugins.response.app.parsers.ports': lambda value: json.dumps([dict(pid=value, port=value)]),
    'plugins.response.app.parsers.process': str,
    'plugins.response.app.parsers.processguids':
        'ProcessGuid: {{{0}}}\r\nProcessId: {0}\r\nParentProcessGuid: {{{0}}}\r\nParentProcessId: {0}\r\n'.format,
    'plugins.response.app.parsers.sysmon': 'Id : {0}\r\nRecordId : {0}\r\nUser: {0}'.format,
}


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


@pytest.fixture
async def executors(services):
    """Each command of the abilities as core has it: the ID of the ability and the executor."""
    return [(ability.ability_id, executor) for ability in await services['data_svc'].locate('abilities') for executor in ability.executors]


def _traits(text):
    return [variable.split('[')[0] for variable in VARIABLE.findall(text or '')]


def _quotes_at(command, position, escape):
    """The quotes in which a place of a command stands: ', " or none. Between two ' nothing is escaped."""
    quotes, index = '', 0
    while index < position:
        if command[index] == escape and quotes != "'" and not (escape == '^' and quotes):
            index += 1
        elif command[index] == quotes:
            quotes = ''
        elif not quotes and command[index] in '\'"':
            quotes = command[index]
        index += 1
    return quotes


async def _stays_one_value(name, command, trait):
    """True if core puts each character into the command in such a way that the rest of the command stands in the same quotes as before."""
    if name not in escape_ref:
        return False
    escape = escape_ref[name]['escape_prefix']
    before = [_quotes_at(command, match.start(), escape) for match in VARIABLE.finditer(command) if _traits(match.group()) == [trait]]
    for character in string.punctuation:
        built, _, _ = await BasePlanningService._build_single_test_variant(command, [Fact(trait, character + END)], name)
        if [_quotes_at(built, match.start(), escape) for match in re.finditer(END, built)] != before:
            return False
    return True


async def test_each_place_that_takes_only_a_number_or_an_id_has_a_form(executors):
    """Every command of the plugin, also for the clean-up. What core puts in without a change, such as the group, has no place there."""
    places, need_form = set(), defaultdict(set)
    for ability_id, executor in executors:
        for command in (executor.command, *executor.cleanup, *(variation.command for variation in executor.variations)):
            for trait in _traits(command):
                places.add((ability_id, executor.platform, executor.name, trait))
                if not await _stays_one_value(executor.name, command, trait):
                    need_form[trait].add(ability_id)
    used = {trait for *_, trait in places}
    assert not used & {_traits(name)[0] for name in Agent.RESERVED.values() if isinstance(name, str)}
    assert not {trait: ids for trait, ids in need_form.items() if trait not in FORMS}, 'These need a form in app/agent_values.py, or other quotes.'
    assert not set(FORMS) - used, 'No command needs these forms any more.'
    assert len(places) >= 90 and len(need_form) >= 10, (len(places), len(need_form))


def test_no_form_has_a_character_with_a_meaning():
    """Neither for a program that core knows nor for another one, at any place in the value."""
    others = {'-', '='}
    assert not [name for name, ref in escape_ref.items() if others & {*ref['special'], ref['escape_prefix']}]
    for trait in FORMS:
        assert has_form(trait, '42') and has_form(trait, 42)
        for value in ('', None, 4.2, [42], '\u0664\u0662', '4' * 1000):
            assert not has_form(trait, value), (trait, value)
        for character in set(string.punctuation) - others:
            assert not [value for value in ('4%s2', '%s42', '42%s') if has_form(trait, value % character)], (trait, character)
        for space in string.whitespace:
            assert not has_form(trait, '4%s2' % space), (trait, space)


def test_the_ids_of_processes_have_their_form():
    guids = [trait for trait, form in FORMS.items() if form is PROCESS_GUID]
    assert guids
    for value in (str(uuid.uuid4()), str(uuid.uuid4()).upper(), *(BaseWorld.encode_string('%s-%s' % (uuid.uuid4(), 'x' * i)) for i in range(3))):
        assert all(has_form(trait, value) for trait in guids), value


def test_each_parser_has_an_example():
    assert set(OUTPUTS) == PARSERS


async def _parse(executor, value):
    """What core learns from a command that prints this value: the facts of its link, and the facts that the link was built with."""
    link = Link(command='', paw='bluepaw', ability=MagicMock(ability_id='any'), executor=executor, status=0)
    link.used = [Fact(trait, 'given') for trait in dict.fromkeys(_traits(executor.command))]
    for parser in executor.parsers:
        await link.parse(None, BaseWorld.encode_string(OUTPUTS[parser.module](value)))
    return link.facts, link.used


async def test_the_parsers_find_only_values_with_their_form(executors, monkeypatch):
    """Whatever the agent reports, and whichever trait has a form: each trait that a parser looks for gets one here. A value
    that the command was given stays as it is, because it is no news from the agent."""
    parsed = set()
    for ability_id, executor in executors:
        looks_for = {trait for parser in executor.parsers for config in parser.parserconfigs for trait in (config.source, config.target) if trait}
        own = {parser.module for parser in executor.parsers} & PARSERS
        if len(own) < len(executor.parsers):
            assert not looks_for & set(FORMS), 'Another plugin reads the output of %s and does not know these forms.' % ability_id
            continue
        parsed |= own
        with monkeypatch.context() as patch:
            for trait in looks_for - set(FORMS):
                patch.setitem(FORMS, trait, WHOLE_NUMBER)
            facts, _ = await _parse(executor, '42')
            assert looks_for <= {fact.trait for fact in facts}, ability_id
            for character in string.punctuation:
                facts, used = await _parse(executor, 'a%sb' % character)
                assert not [(fact.trait, fact.value) for fact in facts + used if fact.value != 'given' and not has_form(fact.trait, fact.value)], ability_id
                assert {fact.trait for fact in used if fact.value == 'given'} == set(_traits(executor.command))
    assert parsed == PARSERS


async def test_the_log_says_that_a_parser_left_something_out(executors, caplog):
    executor = next(executor for _, executor in executors for parser in executor.parsers if parser.module.endswith('.processguids'))
    await _parse(executor, '42')
    assert not caplog.messages
    await _parse(executor, 'forty-two!')
    assert [line for line in caplog.messages if 'host.process.guid' in line]
    assert 'forty-two!' not in caplog.text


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
