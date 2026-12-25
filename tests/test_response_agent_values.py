"""A value that an agent reports stays one value in the command that it goes into.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import ast
import base64
import copy
import glob
import itertools
import json
import os
import pathlib
import re
import resource
import shutil
import signal
import string
import subprocess
import sys
import uuid
from collections import namedtuple
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.objects.c_adversary import Adversary
from app.objects.c_agent import Agent
from app.objects.c_obfuscator import Obfuscator
from app.objects.c_operation import Operation
from app.objects.c_planner import Planner
from app.objects.c_source import Source
from app.objects.secondclass.c_fact import Fact, escape_ref
from app.objects.secondclass.c_link import Link
from app.objects.secondclass.c_relationship import Relationship
from app.service.data_svc import DataService
from app.service.knowledge_svc import KnowledgeService
from app.service.planning_svc import PlanningService
from app.service.rest_svc import RestService
from app.utility.base_planning_svc import BasePlanningService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response.app.agent_values import FORMS, HASH_OR_BACKUP, LINE, PROCESS_GUID, TEXT, WHOLE_NUMBER, get_traits_from_user, has_form
from plugins.response.app.requirements.base_requirement import BaseRequirement
from plugins.response.app.response_svc import ResponseService

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ABILITY_FILES = glob.glob(os.path.join(PLUGIN_DIR, 'data', 'abilities', '**', '*.yml'), recursive=True)
PARSERS, REQUIREMENTS = ({'plugins.response.app.%s.%s' % (kind, os.path.splitext(os.path.basename(path))[0])
                          for path in glob.glob(os.path.join(PLUGIN_DIR, 'app', kind, '*.py'))} for kind in ('parsers', 'requirements'))
KNOW_CRON_JOBS, FIND_CRON_JOBS = 'ba907d7a-b334-47e7-b652-4e481b5aa534', 'ee54384f-cfbc-4228-9dc1-cc5632307afb'
REMOVE_CRON_JOB = '32e563bb-ba06-4bcc-b817-fc2c434c0b66'
BACKUPS = '/tmp/sensitive_file_backups/'  # where the commands for sh keep the backups that they report
EARLIER_LIST = '/tmp/baseline_cronjobs_list.txt'  # where earlier versions kept the known cron jobs
VARIABLE = BasePlanningService.re_variable
HOW = 'The top of app/agent_values.py says how a value goes into a command.'
NEW_PROGRAM = 'This command uses something new. If it takes a text as it is, add it to the list at the top of this file: %s'

# How the programs read a command. The code does not tell this.
QUOTES = {
    'psh': {**dict.fromkeys('"\u201c\u201d\u201e', '"'), **dict.fromkeys("'\u2018\u2019\u201a\u201b", "'")},
    'cmd': {'"': '"'},
    'elasticsearch': {'"': '"', '/': '/'},
}
QUOTES['pwsh'] = QUOTES['psh']
BRACKETS = {'(': ')', '{': '}'}
ODD = string.punctuation + string.whitespace + ''.join(quote for quote in QUOTES['psh'] if quote not in string.punctuation)
END = 'ENDOFVALUE'
# What a PowerShell command with a reported text may use. The code does not tell this.
TAKES_TEXT = {'if', 'else', 'foreach', 'echo', 'Add-Content', 'Compress-Archive', 'Copy-Item', 'Expand-Archive', 'Get-ChildItem', 'Get-FileHash',
              'Get-Item', 'New-Item', 'Out-Null', 'Remove-Item', 'Test-Path', 'Unregister-ScheduledTask', 'Where-Object', 'exit'}
# The programs that a command for sh with a reported text may start. The first take the text as an argument, also one that is only -,
# the others only do something else, because they read more than a text in it. The code does not tell this.
TAKES_ARGUMENT, OTHER_PROGRAMS = {'cp', 'crontab', 'mkdir', 'rm', 'tar'}, {'awk', 'cut', 'gzip', 'sha256sum', 'shasum'}
# The options with which a program takes the next argument as it is, also one that begins with -. The code does not tell this.
TAKES_VALUE = {('crontab', '-u')}
# How a command starts to put a file or a directory in a place. The code does not tell this.
PUTS = re.compile(r'\b(cp|mv|cat(?=[^;|]*>)|tar -x\w*|Copy-Item|Move-Item|Expand-Archive)\b')
SHELLS = [name for name in ('sh', 'bash', 'dash') if shutil.which(name)]
PLATFORM = 'darwin' if sys.platform == 'darwin' else 'linux'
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


Place = namedtuple('Place', 'ability_id name command trait')


@pytest.fixture
async def places(services):
    """Each value in each command of the plugin, also for the clean-up, with the command on one line as the agent gets it. What
    only a user gives is left out: test_what_only_a_user_gives_never_comes_from_an_agent."""
    found = []
    for ability in await services['data_svc'].locate('abilities'):
        from_user = get_traits_from_user(ability)
        for executor in ability.executors:
            for command in (executor.test, *executor.cleanup, *(variation.command for variation in executor.variations)):
                command = BaseWorld.decode_bytes(BaseWorld.encode_string(command))
                found += [Place(ability.ability_id, executor.name, command, trait) for trait in dict.fromkeys(_traits(command)) if trait not in from_user]
    return found


def _read(command, name):
    """Go through a command as its program does. For each character, and for the end: the quotes and brackets that are open there,
    and where the words start that it belongs to."""
    escape, read, escaped = escape_ref.get(name, {}).get('escape_prefix'), [], False
    parts = [('', 0)]  # what closes the part of the command, and where its words start
    for index, character in enumerate(command):
        closer, start = parts[-1]
        read.append((tuple(closer for closer, _ in parts), start))
        quote, in_text = QUOTES[name].get(character), closer in QUOTES[name].values()
        if escaped:
            escaped = False
        elif character == escape and closer != "'" and not (name == 'cmd' and in_text):
            escaped = True
        elif closer and closer in (quote, character):
            parts.pop()
            if character == '}':
                parts[-1] = (parts[-1][0], index + 1)
        elif quote and not in_text:
            parts.append((quote, start))
        elif character in BRACKETS and (not in_text or closer == '"' and command[:index].endswith('$')):
            parts.append((BRACKETS[character], index + 1))
        elif character in ';|=\n' and not in_text:
            parts[-1] = (closer, index + 1)
    return read + [(tuple(closer for closer, _ in parts), parts[-1][1])]


def _get_word(command, start):
    return re.match(r'\s*([\w%?&.-]*)', command[start:]).group(1)


async def _build(command, values, name):
    built, _, _ = await BasePlanningService._build_single_test_variant(command, [Fact(trait, value) for trait, value in values.items()], name)
    return built


async def test_each_value_stays_at_its_place(places):
    """For every program but sh. No character of a value ends the text that the value stands in, or starts a new one: a form does
    not allow it, or core makes it a plain one."""
    wrong, checked = set(), 0
    for place in places:
        if place.name == 'sh':
            continue
        before = _read(place.command, place.name)
        starts = [match.start() for match in VARIABLE.finditer(place.command) if _traits(match.group()) == [place.trait]]
        expected = [(before[at][0], _get_word(place.command, before[at][1])) for at in starts] + [before[-1][0]]
        if FORMS.get(place.trait, TEXT) in (TEXT, LINE) and {before[at][0][-1] for at in starts} != {'"'}:
            wrong.add((place.ability_id, place.name, place.trait, 'not in double quotes'))
        for character in ODD:
            if has_form(place.trait, '4%s2' % character):
                built = await _build(place.command, {place.trait: 'x%s%s%sx' % (character, END, character)}, place.name)
                after = _read(built, place.name)
                found = [after[match.start()] for match in re.finditer(END, built)]
                checked += 1
                if [(opened, _get_word(built, start)) for opened, start in found] + [after[-1][0]] != expected:
                    wrong.add((place.ability_id, place.name, place.trait, character))
    assert not wrong, HOW
    assert checked >= 360, checked


async def test_a_powershell_command_only_uses_what_takes_a_text_as_it_is(places):
    """Each command that a reported text stands in. It also calls no method, because the test does not know what that does."""
    used = set()
    for command in {place.command for place in places if place.name in ('psh', 'pwsh') and FORMS.get(place.trait, TEXT) in (TEXT, LINE)}:
        words = {_get_word(command, start) for _, start in _read(command, 'psh')}
        assert not {word for word in words if re.match(r'[A-Za-z%?&.]', word)} - TAKES_TEXT, NEW_PROGRAM % command
        assert not re.search(r'(::|\.)\w+\(', command), command
        used |= words
    assert not TAKES_TEXT - used, 'No command uses these any more.'


async def test_what_only_a_user_gives_never_comes_from_an_agent(services):
    """An operation asks the requirement of the ability. The automatic response has no requirements, so it leaves out what an
    agent has reported for such a trait. A value of the step is from the user."""
    data_svc, response_svc, checked = services['data_svc'], ResponseService(services), 0
    for ability in await data_svc.locate('abilities'):
        for executor in ability.executors:
            traits = set(_traits(executor.test))
            agent = await data_svc.store(Agent(paw='bluepaw', group='blue', platform=executor.platform, executors=[executor.name], privilege='Elevated'))
            for from_user in traits & get_traits_from_user(ability):
                reported = [Fact(trait, '42') for trait in traits]
                assert not await response_svc.task_agent_with_step(agent, ability.ability_id, reported), (ability.ability_id, from_user)
                step = Adversary(atomic_ordering=[dict(ability_id=ability.ability_id, metadata=dict(step_id='1', executor_facts={
                    executor.platform: [dict(trait=from_user, value='43')]}))]).steps[0]
                link, = await response_svc.task_agent_with_step(agent, step, reported)
                assert [fact.value for fact in link.used if fact.trait == from_user] == ['43']
                checked += 1
            await data_svc.remove('agents', dict(paw=agent.paw))
    assert checked >= 12, checked


STAND_IN = '''#!/bin/sh
{ printf '%s' "${0##*/}"; for argument; do printf '<%s>' "$argument"; done; printf ' in %s' "$PWD"; } > "$CALLS/$$"
'''


def _write_program(path, text):
    path.write_text(text)
    path.chmod(0o755)


def _move(command, folder):
    """The command as the agent gets it, on one line, with folders of the test for the folders of the system."""
    def move(match):
        os.makedirs(os.path.dirname('%s%s' % (folder, match.group())), exist_ok=True)
        return '%s%s' % (folder, match.group())

    return re.sub(r'''(?<=[\s"'])/(?!dev/)[\w/.-]+''', move, BaseWorld.decode_bytes(BaseWorld.encode_string(command)))


async def _run(shell, command, values, kind, folder):
    """What a command does in a real shell when its values name a file, a directory or nothing: the programs that it starts with
    their arguments, the files that it leaves, its output and its errors. The programs are stand-ins, and the folders of the
    system are folders of the test. Each backup is there."""
    programs, calls, system, work = folders = [folder / name for name in ('programs', 'calls', 'system', 'work')]
    for path in folders:
        path.mkdir(parents=True)
    _write_program(folder / 'stand-in', STAND_IN)
    for word in set(re.findall(r'[a-z][\w-]*', command)) | set(SHELLS):
        (programs / word).symlink_to(shutil.which(word) if word in SHELLS else folder / 'stand-in')

    built = await _build(_move(command, system), values, 'sh')
    for trait, value in values.items():
        if FORMS.get(trait) is HASH_OR_BACKUP:
            (_get_backups(system) / value).write_text('backup')
        path = work / value
        if kind == 'directory':
            path.mkdir(parents=True)
        elif kind == 'file':
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('')
    result = subprocess.run([shutil.which(shell), '-c', built], cwd=work, env=dict(PATH=str(programs), CALLS=str(calls)), capture_output=True, timeout=60)
    files = [path for top in (system, work) for path in top.rglob('*') if path.is_file()]
    # An error has the number of a line, and bash can write a name in quotes of its own.
    errors = re.sub(r'(?m)(?<=: )(line )?\d+: ', '', result.stderr.decode())
    errors = re.sub(r"\$('(?:[^'\\]|\\.)*')", lambda quoted: ast.literal_eval('b' + quoted.group(1)).decode(), errors)
    effects = ['program ' + path.read_bytes().decode() for path in calls.iterdir()] + ['file %s: %s' % (path, path.read_bytes().decode()) for path in files] + \
              ['output ' + result.stdout.decode(), 'errors ' + errors]
    return [effect.replace(str(folder), '') for effect in effects]


@pytest.mark.parametrize('kind', ['file', 'directory', 'nothing'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_command_for_sh_does_the_same_with_every_value(places, tmp_path, shell, kind):
    """Once with a plain word for each value, once with a value that has every odd character, each with an n after it: some shells
    print \\n as a new line, once with a value that looks like an option, and once with only -, which has a meaning of its own for some
    commands. Only the value itself is another one."""
    commands, used, takes_argument = {}, set(), set()
    for place in places:
        rest = ''.join('%sn' % character for character in ODD if has_form(place.trait, 'x%sn' % character))
        if place.name == 'sh' and (rest or place.trait not in FORMS):
            commands.setdefault(place.command, {})[place.trait] = rest
    for number, (command, rests) in enumerate(commands.items()):
        numbers = dict.fromkeys(set(_traits(command)) - set(rests), '9' * 20)
        plain = {trait: 'value%dx' % index for index, trait in enumerate(rests)}
        odd = {trait: plain[trait] + rests[trait] for trait in rests}
        option = {trait: '-n' + 'n' * index for index, trait in enumerate(rests)}  # echo does not print this
        effects = await _run(shell, command, {**plain, **numbers}, kind, tmp_path / ('%d-plain' % number))
        for name, others in (('odd', odd), ('option', option), *((trait, {trait: '-'}) for trait in rests)):
            others = {trait: value for trait, value in others.items() if has_form(trait, value)}
            expected = effects
            for trait, value in others.items():
                expected = [effect.replace(plain[trait], value) for effect in expected]
            assert sorted(await _run(shell, command, {**plain, **others, **numbers}, kind, tmp_path / ('%d-%s' % (number, name)))) == sorted(expected), HOW
        started = [(re.match('program ([^< ]*)', effect).group(1), re.findall('<(.*?)>', effect)) for effect in effects if effect.startswith('program ')]
        assert {name for name, _ in started} <= TAKES_ARGUMENT | OTHER_PROGRAMS, NEW_PROGRAM % command
        takes_argument |= {name for name, arguments in started if 'value' in ''.join(arguments)}
        assert takes_argument <= TAKES_ARGUMENT, NEW_PROGRAM % command
        before = [(name, arguments[:index]) for name, arguments in started for index, argument in enumerate(arguments) if argument.startswith('value')]
        used |= {(name, *others[-1:]) for name, others in before if '--' not in others}
        used |= {(name, argument) for name, arguments in started for argument in arguments if argument.startswith('-') and 'value' in argument}
    assert used <= TAKES_VALUE, 'A value can begin with -. Put -- before it, or add the option before it to the list at the top of this file. Keep it apart from the option.'
    assert not TAKES_VALUE - used, 'No command uses these any more.'
    assert takes_argument == TAKES_ARGUMENT, 'No command came to the others.'
    assert len(commands) >= 8 and SHELLS, len(commands)
    assert not [name for name in TAKES_ARGUMENT | OTHER_PROGRAMS if not re.search(r'\b%s\b' % name, ' '.join(commands))], 'No command starts these any more.'


CONSTANT = r"""\s+(?:'[^'\\]*'|"[^"\\$`#]*"|(?!-)[\w./:=*-]+)"""


def _get_commands_for_sh(executors):
    """Also for the clean-up, and also with what only a user gives."""
    return [command for _, executor in executors if executor.name == 'sh' for command in (executor.test, *executor.cleanup)]


async def test_no_command_for_sh_gives_echo_more_than_a_constant(executors):
    """Some shells read a backslash in what echo prints, others do not, and an option is not printed. printf '%s\\n' prints every
    text as it is."""
    commands = _get_commands_for_sh(executors)
    assert not [command for command in commands if re.search(r'\becho\b(?!(?:%s)*\s*(?:$|[;|&)>]))' % CONSTANT, command)], HOW
    assert len(commands) >= 40, len(commands)


async def test_every_cd_in_a_command_for_sh_has_the_option_p(executors):
    changes = [change for command in _get_commands_for_sh(executors) for change in re.findall(r'(?<![\w$./-])cd(?![\w./=-])\s*\S*', command)]
    assert not [change for change in changes if not re.fullmatch(r'cd\s+-P', change)], HOW
    assert len(changes) >= 8, len(changes)


async def test_every_command_finds_what_a_user_names_in_the_same_way(executors):
    """Also for the clean-up. Whether this one way is right is a question for test_what_is_watched_is_found_when_it_changes_and_put_back."""
    commands = _get_commands_for_sh(executors)
    searches = [search for command in commands for search in re.findall(r'\bfind \$\(.*', command)]
    assert len({re.sub('-type [df]', '', search[:search.rindex('while')]) for search in searches}) == 1, HOW
    assert len(searches) >= 12, len(searches)


async def test_an_agent_with_one_executor_gets_each_command_for_it(services):
    """For each name of an executor in the files. More than one can stand before a command, with a comma between them."""
    checked = 0
    for filename in ABILITY_FILES:
        for ability in itertools.chain(*BaseWorld.strip_yml(filename)):
            stored, = await services['data_svc'].locate('abilities', dict(ability_id=ability['id']))
            for platform, executors in ability['platforms'].items():
                for name in ','.join(executors).split(','):
                    agent = Agent(paw='bluepaw', group='blue', platform=platform, executors=[name.strip()], privilege='Elevated')
                    assert await agent.get_preferred_executor(stored), (ability['id'], name)
                    checked += 1
    assert checked >= 55, checked


async def test_the_forms_are_those_of_values_in_commands(places):
    used = {place.trait for place in places}
    assert not used & {_traits(name)[0] for name in Agent.RESERVED.values() if isinstance(name, str)}, 'Core puts these in without a change.'
    assert not set(FORMS) - used, 'No command needs these forms any more.'
    assert len(places) >= 70, len(places)


def test_a_number_or_an_id_has_no_other_character():
    for trait, others in [(trait, {WHOLE_NUMBER: '', PROCESS_GUID: '+/-_=', HASH_OR_BACKUP: ''}[form]) for trait, form in FORMS.items() if form not in (TEXT, LINE)]:
        assert has_form(trait, '42') and has_form(trait, 42)
        for value in ('', None, 4.2, [42], '\u0664\u0662', '4' * 1000):
            assert not has_form(trait, value), (trait, value)
        for character in set(string.punctuation) - set(others):
            assert not [value for value in ('4%s2', '%s42', '42%s') if has_form(trait, value % character)], (trait, character)
        for space in string.whitespace:
            assert not has_form(trait, '4%s2' % space), (trait, space)


# The GUID of Sysmon, and what others write as the ID of a process: Base64 of a text or of any bytes, in both alphabets.
PROCESS_IDS = [str(uuid.UUID(int=0xfedc << 112)), str(uuid.UUID(int=0xfedc << 112)).upper(),
               *(BaseWorld.encode_string('%s-%s' % (uuid.UUID(int=1), 'x' * length)) for length in range(3)),
               *(encode(bytes(range(first, first + 12))).decode() for first in range(245) for encode in (base64.b64encode, base64.urlsafe_b64encode))]


def test_the_ids_of_processes_have_their_form():
    guids = [trait for trait, form in FORMS.items() if form is PROCESS_GUID]
    assert guids and set('+/-_=') <= set(''.join(PROCESS_IDS))
    assert not [value for value in PROCESS_IDS if not all(has_form(trait, value) for trait in guids)]


async def test_a_search_gives_all_its_facts_whatever_the_id_of_the_process(executors):
    searches = {ability_id: executor for ability_id, executor in executors for parser in executor.parsers if parser.module.endswith('.ecs_sysmon')}
    assert len(searches) >= 3
    for executor in searches.values():
        looks_for = {trait for parser in executor.parsers for config in parser.parserconfigs for trait in (config.source, config.target)}
        for value in {next(value for value in PROCESS_IDS if character in value) for character in '+/-_=f'}:
            process = dict(entity_id=value, pid=42, name='a.exe', parent=dict(entity_id=value))
            link = await _parse(executor, value, json.dumps(dict(_id='1', _source=dict(process=process, user=dict(domain='a', name='b')))))
            assert looks_for <= {fact.trait for fact in link.facts}, value


def test_each_parser_has_an_example():
    assert set(OUTPUTS) == PARSERS


def _set_result(link, exit_code):
    """As an agent reports it: a command with another exit code than 0 has failed, and core reads nothing from it."""
    link.set_result(link.states['ERROR' if exit_code else 'SUCCESS'], exit_code)


async def _parse(executor, value, output=None, exit_code=0):
    """What core learns from a command that prints this value, or exactly this output: a link with its facts and relationships."""
    link = Link(command='', paw='bluepaw', ability=MagicMock(ability_id='any'), executor=executor)
    _set_result(link, exit_code)
    link.used = [Fact(trait, 'given') for trait in dict.fromkeys(_traits(executor.command))]
    for parser in executor.parsers:
        await link.parse(None, BaseWorld.encode_string(OUTPUTS[parser.module](value) if output is None else output))
    return link


async def test_the_parsers_find_only_values_with_their_form(executors, monkeypatch):
    """Whatever the agent reports, and whichever trait has a form: each trait that a parser looks for gets one here. A value
    that the command was given stays as it is, because it is no news from the agent."""
    parsed = set()
    for ability_id, executor in executors:
        looks_for = {trait for parser in executor.parsers for config in parser.parserconfigs for trait in (config.source, config.target) if trait}
        own = {parser.module for parser in executor.parsers} & PARSERS
        if len(own) < len(executor.parsers):
            assert not (looks_for - set(_traits(executor.command))) & set(FORMS), 'Another plugin reads the output of %s and does not know these forms.' % ability_id
            continue
        parsed |= own
        with monkeypatch.context() as patch:
            for trait in looks_for:
                patch.setitem(FORMS, trait, WHOLE_NUMBER)
            link = await _parse(executor, '42')
            assert looks_for <= {fact.trait for fact in link.facts}, ability_id
            for character in string.punctuation:
                link = await _parse(executor, 'a%sb' % character)
                assert not [(fact.trait, fact.value) for fact in link.facts + link.used if fact.value != 'given' and not has_form(fact.trait, fact.value)], ability_id
                assert {fact.trait for fact in link.used if fact.value == 'given'} == set(_traits(executor.command))
    assert parsed == PARSERS


async def test_an_empty_line_in_a_report_takes_nothing_away(executors):
    """For every parser. Some commands for PowerShell end a line themselves, and PowerShell ends it once more."""
    parsed = set()
    for ability_id, executor in executors:
        for module in {parser.module for parser in executor.parsers} & PARSERS:
            expected, *others = [sorted((fact.trait, fact.value.strip()) for fact in (await _parse(executor, None, report % OUTPUTS[module]('42'))).facts)
                                 for report in ('%s', '%s\n\n', '%s\n\r\n', '\r\n%s\r\n \r\n')]
            assert expected and others == [expected] * len(others), (ability_id, module)
            parsed.add(module)
    assert parsed == PARSERS


async def test_a_parser_takes_a_text_as_it_is_or_leaves_it_out(executors):
    """On each line of a report. Core cuts the white space at the ends of a value before it goes into a command, and what is left can be
    the name of something else. A carriage return is not tried, because it can belong to the end of the line."""
    checked = 0
    for ability_id, executor in executors:
        for parser in executor.parsers:
            for config in parser.parserconfigs if parser.module in PARSERS else ():
                for space, line in itertools.product(set(WHITE_SPACE) - {'\r'}, range(3) if FORMS.get(config.source) is TEXT else ()):
                    texts = ['first', 'second', 'third']
                    texts[line:line] = [space + 'a', 'a' + space]
                    link = await _parse(executor, None, '\n'.join(OUTPUTS[parser.module](text) for text in texts))
                    assert {fact.value for fact in link.facts if fact.trait == config.source} == {'first', 'second', 'third'}, (ability_id, space)
                    checked += 1
    assert checked >= 1000, checked


async def test_the_log_says_that_a_parser_left_something_out(executors, caplog):
    executor = next(executor for _, executor in executors for parser in executor.parsers if parser.module.endswith('.processguids'))
    await _parse(executor, '42')
    assert not caplog.messages
    await _parse(executor, 'forty-two!')
    assert [line for line in caplog.messages if 'host.process.guid' in line]
    assert 'forty-two!' not in caplog.text


# In the folder of a test: what the agent has itself, and there the errors of its last command and the exit code.
AGENT, ERRORS, EXIT_CODE = 'agent', 'agent/errors', 'agent/exit_code'
LANGUAGES = ['C', 'C.UTF-8']  # of the agent, which often has the first if the system has started it
FULL_AT = 2 ** 16  # bytes of a file that a full disk still takes
# What the commands below ask for the users and their jobs: there is one user, whose crontab is a file of the test. rm only takes
# files of the test, so that a wrong command does no harm.
SYSTEM = '''#!/bin/sh
case "${0##*/} $3" in
  getent*) echo someone:x ;;
  dscl*) echo someone ;;
  'crontab -l') cat "$CRONTAB" ;;
  crontab*) cp "$3" "$CRONTAB" ;;
  rm*) for path; do case "$path" in "$FOLDER"/*) ;; /*) exit 1 ;; esac; done; exec /bin/rm "$@" ;;
esac
'''


@pytest.fixture
def run(tmp_path):
    """Run a command in a real shell with the real programs of this machine, and return its output. Its errors and its exit code
    are in files. With full_at no file gets larger than that: a program writes the first part and then gets an error, as on a full disk."""
    programs, work = tmp_path / AGENT / 'programs', tmp_path / 'work'
    programs.mkdir(parents=True)
    work.mkdir()
    for name in ('getent', 'dscl', 'crontab', 'rm'):
        _write_program(programs / name, SYSTEM)
    env = dict(HOME=str(tmp_path / AGENT), OLDPWD=str(tmp_path), FOLDER=str(tmp_path), CRONTAB=str(tmp_path / 'crontab'), PATH=os.pathsep.join([str(programs), os.environ['PATH']]))

    async def _run_command(shell, command, values=(), language=LANGUAGES[-1], full_at=None):
        def fill_disk():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (full_at, full_at))

        built = await _build(_move(command, tmp_path), dict(values), 'sh')
        result = subprocess.run([shutil.which(shell), '-c', built], cwd=work, env=dict(env, LANG=language), capture_output=True, timeout=60,
                                preexec_fn=fill_disk if full_at else None)
        (tmp_path / ERRORS).write_bytes(result.stderr)
        (tmp_path / EXIT_CODE).write_text(str(result.returncode))
        return result.stdout.decode()
    return _run_command


def _get_exit_code(folder):
    return int((folder / EXIT_CODE).read_text())


WHITE_SPACE = [chr(code) for code in range(sys.maxunicode) if chr(code).isspace() and chr(code) != '\n']  # what a parser and core cut
BESIDE = [other for space in WHITE_SPACE for other in (chr(ord(space) - 1), chr(ord(space) + 1)) if not other.isspace()]  # what nobody cuts


@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_new_cron_job_is_found_and_removed_whatever_its_text(executors, run, tmp_path, shell, platform):
    """From the crontab through the search, its parser and the command that removes a job. Every job that was there before stays as
    it is, also one that is a new job with one character more, and so does every comment and a job that is not UTF-8 or has a carriage
    return in it."""
    know, find, remove = (next(executor for ability_id, executor in executors if ability_id == wanted and executor.platform == platform)
                          for wanted in (KNOW_CRON_JOBS, FIND_CRON_JOBS, REMOVE_CRON_JOB))
    new = ['* * * * * a%sb' % character for character in ODD if not character.isspace()] + \
          ['* * * * * a\\%sb' % character for character in string.punctuation + string.digits] + \
          ['* * * * * %s' % ''.join('\\%s' % letter for letter in string.ascii_letters), '* * * * * "a" \'b\' $c', '0 5 * * 1 x$',
           '@daily [ -x a ] && (b; c) | d > /dev/null 2>&1', '* * * * * a', '* * * * *  a', '* * * * * a > b > c', '0 1 * * * twice', '0 1 * * * twice'] + \
          ['%s0 %d * * * a%s' % (space, number, space * 2) for number, space in enumerate(WHITE_SPACE)]
    old = ['\t0 2 * * * stays \r', '0 4 * * * inside'] + [job.strip() + more for number, job in enumerate(new) for more in ('x', BESIDE[number % len(BESIDE)])]
    crontab = tmp_path / 'crontab'
    crontab.write_bytes('\n'.join(old + ['']).encode())
    earlier_list = pathlib.Path(_move(' ' + EARLIER_LIST, tmp_path).strip())
    earlier_list.write_text('\n')  # some of the known jobs stand there in another form
    assert not (await run(shell, find.test)).strip(), 'The search must not compare with the list of an earlier version'
    await run(shell, know.test)
    old[1:1] = ['# 0 3 * * * a comment', ' \t# 0 3 * * * a comment', '* * * * * caf\udce9', '0 4 * * * in\rside']  # the third has the byte E9
    crontab.write_bytes('\n'.join(old[:9] + new + old[9:] + ['']).encode(errors='surrogateescape'))
    link = await _parse(find, None, await run(shell, find.test))
    found = [(relationship.source.value, relationship.target.value) for relationship in link.relationships]
    assert sorted(found) == sorted(('someone', job.strip()) for job in new)
    for user, job in found:
        await run(shell, remove.test, {'host.user.name': user, 'host.new.cronjob': job})
    assert crontab.read_bytes().decode(errors='surrogateescape').split('\n') == old + ['']
    assert len(WHITE_SPACE) >= 28 and len(BESIDE) >= 20


def _get_jobs_of_bytes():
    """Each first byte that is no ASCII, by itself and with up to three others after it: the first of them with the values between
    which it can make a character or not."""
    rests = [bytes([second]) + b'\x80' * more for second in (0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf) for more in range(3)]
    return [b'* * * * * a%sb' % (bytes([first]) + rest) for first in range(0x80, 0x100) for rest in (b'', *rests)]


def _is_utf_8(job):
    try:
        return bool(job.decode())
    except UnicodeDecodeError:
        return False


@pytest.mark.parametrize('language', LANGUAGES)
@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_the_search_reports_every_new_cron_job_that_is_utf_8(executors, run, tmp_path, shell, platform, language):
    """Core reads a report as UTF-8. The search leaves out a job that is something else, and says how many."""
    know, find = (next(executor for ability_id, executor in executors if ability_id == wanted and executor.platform == platform)
                  for wanted in (KNOW_CRON_JOBS, FIND_CRON_JOBS))
    jobs, crontab = _get_jobs_of_bytes(), tmp_path / 'crontab'
    crontab.write_bytes(b'* * * * * known\n* * * * * known \xff\n')
    await run(shell, know.test, language=language)
    crontab.write_bytes(crontab.read_bytes() + b'\n'.join(jobs + [b'']))
    link = await _parse(find, None, await run(shell, find.test, language=language))
    expected = [job.decode() for job in jobs if _is_utf_8(job)]
    assert sorted(relationship.target.value for relationship in link.relationships) == sorted(expected)
    assert (tmp_path / ERRORS).read_text().startswith('%d ' % (len(jobs) - len(expected)))
    assert len(expected) >= 100 and len(jobs) - len(expected) >= 1000


def _get_backups(folder):
    return pathlib.Path(_move(' ' + BACKUPS, folder).strip())


def _get_files(folder):
    return {path: path.is_file() and path.read_bytes() for path in folder.rglob('*') if path.relative_to(folder).parts[0] != AGENT}


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_command_changes_nothing_when_what_a_value_names_is_not_there(places, run, tmp_path, shell):
    """Each command for sh with a path or a user from a report. Once with a path that goes through a file, so that nobody can go there,
    also when mkdir says that it is there. Once with a path that is there, when nothing else is, for example the backup, and once when only
    the end of the backup is missing. A command that takes only a path has all that it needs then. No user has a crontab."""
    _write_program(tmp_path / AGENT / 'programs' / 'mkdir', '#!/bin/sh\n')
    backups = _get_backups(tmp_path)
    (tmp_path / 'work' / 'file').write_text('')
    (tmp_path / 'work' / 'directory').mkdir()
    (tmp_path / 'work' / 'directory' / 'inside').write_text('')
    (tmp_path / AGENT / 'saved').write_text('')
    subprocess.run(['tar', '-czf', str(backups / 'value'), 'saved'], cwd=tmp_path / AGENT, check=True)
    (backups / 'cut-off').write_bytes((backups / 'value').read_bytes()[:-1])
    commands = {place.command for place in places if place.name == 'sh' and (place.trait.endswith('.path') or place.trait == 'host.user.name')}
    for command in commands:
        traits = set(_traits(command))
        there = {trait: trait.split('.')[0] for trait in traits if trait.endswith('.path')}
        others = ['gone', 'cut-off'] if 'directory' in there.values() else ['gone']  # the backup of a file is a copy, which does not show its end
        for values in ({trait: 'file/value' if trait in there else 'value' for trait in traits},
                       *({**dict.fromkeys(traits, other), **there} for other in others if traits - set(there))):
            before = _get_files(tmp_path)
            await run(shell, command, values)
            assert _get_files(tmp_path) == before, (command, values)
    assert len(commands) >= 7, len(commands)


def _get_backup_configs(executor):
    return [config for parser in executor.parsers for config in parser.parserconfigs if config.edge == 'has_backup']


def _get_restores(executors, names):
    """Each command that puts a backup back, with its executor: one that takes a backup from a report, and a clean-up that puts
    something in a place."""
    backups = {config.target for _, executor in executors for config in _get_backup_configs(executor)}
    return [(executor, command) for _, executor in executors if executor.name in names for command in (executor.test, *executor.cleanup)
            if backups & set(_traits(command)) or command in executor.cleanup and PUTS.search(command)]


async def _make_backup(run, executor, command, values, folder):
    """A file with the text before in it that the command puts back, and the backup. A clean-up has what the command before it makes."""
    if command in executor.cleanup:
        watched, *others = {pathlib.Path(path) for path in re.findall(r'(?<=\s)%s/[\w/.-]+' % re.escape(str(folder)), _move(executor.test, folder))}
        assert not others, 'This command uses more than one file. The test has to know which one the clean-up puts back.'
        watched.write_text('before')
        files = set(_get_files(folder))
        await run('sh', executor.test, values)
        backup, = set(_get_files(folder)) - files
        return watched, backup
    (trait, name), = ((trait, value) for trait, value in values.items() if trait.endswith('.path'))
    path, backup = folder / 'work' / name, _get_backups(folder) / 'value'
    watched = path if trait.startswith('file') else path / 'inside'
    watched.parent.mkdir(exist_ok=True)
    watched.write_text('before')
    if watched == path:
        shutil.copy(path, backup)
    else:
        subprocess.run(['tar', '-czf', str(backup), '.'], cwd=path, check=True)
    return watched, backup


@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_backup_that_is_empty_or_missing_is_not_put_back(executors, run, tmp_path, shell, platform):
    """Each command for sh that puts a backup back, also a clean-up. It changes nothing, it fails, and one line says why. With the
    whole backup it does its work."""
    wrong, restores = [], [(executor, command) for executor, command in _get_restores(executors, ['sh']) if executor.platform == platform]
    for number, (executor, command) in enumerate(restores):
        values = {trait: 'watched%d' % number if trait.endswith('.path') else 'value' for trait in _traits(executor.test)}
        watched, backup = await _make_backup(run, executor, command, values, tmp_path)
        whole = backup.read_bytes()
        for state in ('empty', 'missing', 'whole'):
            backup.unlink(missing_ok=True)
            if state != 'missing':
                backup.write_bytes(whole if state == 'whole' else b'')
            watched.parent.mkdir(exist_ok=True)
            watched.write_text('after')
            before = _get_files(tmp_path)
            output = await run(shell, command, values)
            lines, failed = (output + (tmp_path / ERRORS).read_text()).splitlines(), _get_exit_code(tmp_path) != 0
            if state == 'whole':
                is_right = watched.read_text() == 'before' and not failed and not lines
            else:
                is_right = _get_files(tmp_path) == before and failed and len(lines) == 1 and re.search(r'\bbackup\b.*\bis missing or empty\b', lines[0])
            if not is_right:
                wrong.append((state, command, watched.exists() and watched.read_text(), failed, lines))
        backup.unlink(missing_ok=True)
    assert not wrong
    assert len(restores) >= 3, len(restores)


@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_part_of_a_backup_is_never_put_back(executors, run, tmp_path, shell, platform):
    """From each command for sh that makes a backup to each one that puts it back, a clean-up too. When the disk is full before the backup
    is whole, everything that is watched stays as it is. With enough space the same commands put it back."""
    restores = [(executor, command) for executor, command in _get_restores(executors, ['sh']) if executor.platform == platform]
    makers = [executor for _, executor in executors if executor.platform == platform and executor.name == 'sh' and _get_backup_configs(executor)]
    makers += [executor for executor, command in restores if command in executor.cleanup]
    text = os.urandom(FULL_AT).hex()  # tar cannot make it smaller than FULL_AT
    paths = {trait: tmp_path / 'work' / trait.split('.')[0] for trait in ('file.sensitive.path', 'directory.sensitive.path')}
    watched = [tmp_path / name for name in ('home/someone/.profile', 'Users/someone/.profile', 'etc/profile', 'etc/hosts')] + \
              [paths['file.sensitive.path'], paths['directory.sensitive.path'] / 'inside']
    for maker, full_at in itertools.product(makers, (FULL_AT, None)):
        for path in watched:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        values = {trait: paths.get(trait, 'value') for trait in _traits(maker.test)}
        output = await run(shell, maker.test, values, LANGUAGES[0], full_at)
        assert not full_at or (tmp_path / ERRORS).read_text(), 'This command has not found the disk full: %s' % maker.test
        for path in watched if not full_at else ():
            path.write_text('')
        for relationship in (await _parse(maker, None, output, _get_exit_code(tmp_path))).relationships:
            reported = {fact.trait: fact.value for fact in (relationship.source, relationship.target)}
            for _, command in restores:
                if set(_traits(command)) == set(reported):
                    await run(shell, command, reported)
        for command in maker.cleanup if not _get_backup_configs(maker) else ():
            await run(shell, command, values)
        whole = [path for path in watched if path.read_text().startswith(text)]
        assert whole == watched if full_at else whole, (maker.test, whole)
    assert len(makers) >= 4, len(makers)


AS_USER = pytest.mark.skipif(os.geteuid() == 0, reason='root can read and write every file')


@AS_USER
@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_one_file_that_cannot_be_read_takes_no_other_away(executors, run, tmp_path, shell, platform):
    """Each command for sh that reports a hash or a backup of several things. The first or the last of them cannot be read, or it is not
    there and cannot be created. Core still learns everything about the others, and their backups are there. Of a directory it is the
    file in it that cannot be read, because find on macOS leaves out a directory where nobody can go."""
    folder, checked = tmp_path / 'work', []

    async def _get_reported(executor):
        output = await run(shell, executor.test, {trait: folder / trait.split('.')[0] / '*' for trait in _traits(executor.test)}, LANGUAGES[0])
        link = await _parse(executor, None, output, _get_exit_code(tmp_path))
        return {pathlib.Path(relationship.source.value): relationship.target.value for relationship in link.relationships}

    for name in ('one', 'two', 'three'):
        (folder / 'directory' / name).mkdir(parents=True)
        for path in (folder / 'file' / name, folder / 'directory' / name / 'inside'):
            path.parent.mkdir(exist_ok=True)
            path.write_text(name)
    for home in ('home/someone', 'root', 'Users/someone', 'var/root'):
        (tmp_path / home).mkdir(parents=True)
    for executor in [executor for _, executor in executors if executor.name == 'sh' and executor.platform == platform]:
        targets = {config.target for parser in executor.parsers for config in parser.parserconfigs if FORMS.get(config.target) is HASH_OR_BACKUP}
        if not targets:
            continue
        everything = list(await _get_reported(executor))
        if not everything:
            assert platform != PLATFORM, executor.test  # this system may not have the programs of the other one
            continue
        assert len(everything) >= 3, executor.test
        for path, is_there in itertools.product((everything[0], everything[-1]), (True, False)):
            place = path.parent if not is_there else path if path.is_file() else path / 'inside'
            aside, mode = tmp_path / AGENT / 'aside', place.stat().st_mode
            if not is_there:
                path.rename(aside)
            place.chmod(0 if is_there else 0o555)
            try:
                reported = await _get_reported(executor)
            finally:
                place.chmod(mode)  # pytest has to remove it
            if is_there:
                assert (tmp_path / ERRORS).read_text(), 'This command has not come to what it cannot read: %s' % executor.test
            else:
                aside.rename(path)
            others = set(everything) - {path}
            assert others <= set(reported), (path, is_there, executor.test)
            for other in others if _get_backup_configs(executor) else ():
                backup = _get_backups(tmp_path) / reported[other]
                assert backup.read_bytes() == other.read_bytes() if other.is_file() else backup.stat().st_size, (other, executor.test)
        checked.append(executor)
    assert len([executor for executor in checked if _get_backup_configs(executor)]) >= 3
    assert len(checked) >= (6 if platform == PLATFORM else 3), len(checked)


async def test_a_powershell_command_looks_at_a_backup_before_it_changes_something(executors):
    """Each command for PowerShell that puts a backup back, also a clean-up. PowerShell is not here to run it, so this asks for one way
    to write it: the look at the size of the file comes first, and what follows takes the same file."""
    restores = _get_restores(executors, ['psh', 'pwsh'])
    for _, command in restores:
        look = re.match(r'(\$\w+) = "[^"]+";\s*if \(-not \(Get-Item -LiteralPath \1 -Force -EA silentlycontinue\)\.Length\) '
                        r'\{\s*echo "[^"]*\bbackup \1 is missing or empty\b[^"]*";\s*exit 1;\s*\};', command)
        assert look, command
        assert re.search(r'%s [^;|]*%s(?!\w)' % (PUTS.pattern, re.escape(look.group(1))), command[look.end():]), command
        assert 'backup' not in re.sub(r'%s(?!\w)|#\{.*?\}' % re.escape(look.group(1)), '', command[look.end():]), command
    assert len(restores) >= 3, len(restores)


async def test_a_powershell_command_keeps_or_reports_a_copy_only_when_it_has_worked(executors):
    """Each command for PowerShell that copies a file as a backup, also when its clean-up puts it back. PowerShell is not here to run it, so
    this asks for one way to write it: the next thing after the copy is the question whether it has worked, and nothing else comes from it."""
    of_clean_up = [executor for executor, command in _get_restores(executors, ['psh', 'pwsh']) if command in executor.cleanup]
    makers = of_clean_up + [executor for _, executor in executors if executor.name in ('psh', 'pwsh') and _get_backup_configs(executor)]
    commands = [executor.test for executor in makers if 'Copy-Item' in executor.test]
    for command in commands:
        for after in command.split('Copy-Item')[1:]:
            assert re.match(r'[^;|]*;\s*if \((\$\?\) \{ \$output = [^;]*\};|-not \$\?\) \{ Remove-Item )', after), command
        assert command.count('$output = "$($output)') == command.count('if ($?) { $output = "$($output)'), command
    assert len(commands) >= 3, len(commands)


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_search_has_no_hash_or_backup_of_something_else(executors, run, tmp_path, shell):
    """Each command for sh that looks for what a user has named, when find gives two paths and nobody can go to the second. Neither the
    folder of the agent nor the first path is taken instead."""
    _write_program(tmp_path / AGENT / 'programs' / 'find', '#!/bin/sh\ncase "$*" in *"-type d"*) echo directory ;; *) echo file ;; esac\necho file/value\n')
    (tmp_path / 'work' / 'file').write_text('')
    (tmp_path / 'work' / 'directory').mkdir()
    (tmp_path / 'work' / 'directory' / 'inside').write_text('')
    checked = 0
    for _, executor in executors:
        targets = {config.target for parser in executor.parsers for config in parser.parserconfigs if FORMS.get(config.target) is HASH_OR_BACKUP}
        if executor.name == 'sh' and targets and _traits(executor.test):
            before = set(_get_files(tmp_path))
            output = await run(shell, executor.test, {trait: 'any' for trait in _traits(executor.test)}, LANGUAGES[0])
            assert 'file/value' in output + (tmp_path / ERRORS).read_text(), 'The command has not come to the second path.'
            reported = {relationship.source.value: relationship.target for relationship in (await _parse(executor, None, output, _get_exit_code(tmp_path))).relationships}
            second = reported.pop('file/value', None)
            assert not second or not second.trait.endswith('.hash'), executor.test
            assert reported or executor.platform != PLATFORM, executor.test  # this system may not have the programs of the other one
            made = {path.name for path in set(_get_files(tmp_path)) - before if path.is_file()}
            assert made <= {target.value for target in reported.values()}, executor.test
            checked += 1
    assert checked >= 8, checked


# What a name can have in it. A report has one line for each name and > after it, and TEXT says which quotes no name has.
NAMES = ['two words', 'two  words', 'a\\tb', 'a\\nb', 'a\\101b', 'a\\b', 'ab', 'a*b', 'a?b', 'a[1]b', 'a1b', '-n', '-', 'two', ' two',
         ''.join('%sn' % character for character in ODD if character not in '/>\n' and TEXT.fullmatch('a%sb' % character))]
# Names that a report cannot have. Each is the name of something else when a part of it is missing.
LEFT_OUT = ['two%s' % more for more in (*WHITE_SPACE, '\n', '\nwords', '>', '>words', '\u201d')] + ['a\rb']


def _get_content(path):
    return path.read_bytes() if path.is_file() else {inside.name: inside.read_bytes() for inside in path.iterdir()}


@pytest.mark.parametrize('kind', ['file', 'directory'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_what_is_watched_is_found_when_it_changes_and_put_back(executors, run, tmp_path, shell, kind):
    """Every ability that reports a hash or a backup, for each path that a user gives, in which * is any text, or for the files that
    it finds itself. Then the abilities that take what it has reported, also with the name as it is in the folder of the agent.
    What stands in LEFT_OUT is not reported, and nothing else is reported or changed in its place. A file that was empty stays as it
    is now, because its backup looks like one that could not be written."""
    path_trait, hash_trait = '%s.sensitive.path' % kind, '%s.sensitive.hash' % kind
    here = [executor for _, executor in executors if executor.platform == PLATFORM and executor.name == 'sh']
    reports = [(executor, config.target) for executor in here for parser in executor.parsers if parser.module in PARSERS
               for config in parser.parserconfigs if config.source == path_trait]
    takes = {target: next(executor.test for executor in here if set(_traits(executor.test)) == {path_trait, target}) for _, target in reports}
    backup_trait, = set(takes) - {hash_trait}
    folder, homes = tmp_path / 'work', [tmp_path / name for name in ('home/someone', 'root', 'Users/someone', 'var/root')]
    for path in (*homes, tmp_path / 'elsewhere' / 'inside'):
        path.mkdir(parents=True)
    (folder / 'link').symlink_to(tmp_path / 'elsewhere' / 'inside')
    names = NAMES + ['link/../two']  # this one is elsewhere, and not what stands beside the link
    things, other = [folder / name for name in names + LEFT_OUT], folder / 'other'
    for thing in things:
        if kind == 'file':
            thing.write_text(str(thing))
        else:
            thing.mkdir(exist_ok=True)  # macOS takes some kinds of white space for the same
            if thing != things[0]:  # one directory is empty
                (thing / 'two words').write_text(str(thing))
    other.mkdir() if kind == 'file' else other.write_text('')
    contents = [_get_content(thing) for thing in things]

    found = {target: {} for target in takes}
    for executor, target in reports:
        for given in names + ['*'] if path_trait in _traits(executor.test) else [None]:
            output = await run(shell, executor.test, {path_trait: folder / (given or '')})
            pairs = [(relationship.source.value, relationship.target.value) for relationship in (await _parse(executor, None, output, _get_exit_code(tmp_path))).relationships]
            if given:
                named = re.compile('[^/]*'.join(re.escape(part) for part in given.split('*')))
                expected = [folder / name for name in names if named.fullmatch(name)]
            else:
                expected = [path for top in (*homes, tmp_path / 'etc') for path in top.rglob('*')]
            assert sorted(path for path, _ in pairs) == sorted(map(str, expected)) != [], (given, executor.test)
            found[target].update(pairs)
    assert set(found[hash_trait]) == set(found[backup_trait]) and len(found[hash_trait]) >= len(names)

    for path, known in found[hash_trait].items():
        before, ways = _get_content(pathlib.Path(path)), [way for way in (path, path.removeprefix('%s/' % folder)) if TEXT.fullmatch(way)]
        for way in ways:
            assert not await run(shell, takes[hash_trait], {path_trait: way, hash_trait: known}), way
        for way in ways:
            pathlib.Path(path, *(['new'] if kind == 'directory' else [])).write_text('other')
            assert await run(shell, takes[hash_trait], {path_trait: way, hash_trait: known}) == way + '\n'
            await run(shell, takes[backup_trait], {path_trait: way, backup_trait: found[backup_trait][path]})
            assert _get_content(pathlib.Path(path)) == (before or b'other'), way

    for executor, target in reports:
        await run(shell, executor.test, {path_trait: folder / '*'})
        for command, name in itertools.product(executor.cleanup, names):
            await run(shell, command, {path_trait: folder / name})
        assert [_get_content(thing) for thing in things] == contents
        assert target == hash_trait or not (tmp_path / 'tmp' / 'sensitive_file_backups').exists()


def _report(link, paths):
    """What the command of a link prints for each path: a hash or a backup that only its agent has for only this path, or that the path
    has changed."""
    targets = [config.target for parser in link.executor.parsers for config in parser.parserconfigs]
    return '\n'.join('%s>%s%s%s' % (path, link.paw, path.name, target.split('.')[-1]) if FORMS.get(target) is HASH_OR_BACKUP else str(path)
                     for target in targets for path in paths)


ONLY_FILES = pytest.mark.xfail(strict=True, raises=AssertionError, reason='A directory that a user names without * is reported when it changes, but not put back')


@pytest.mark.parametrize('kind, given', [('file', '*'), ('file', None), ('directory', '*'), pytest.param('directory', None, marks=ONLY_FILES)])
@pytest.mark.parametrize('platform, unreadable', [
    ('linux', None), ('darwin', None), ('windows', None), *(pytest.param(PLATFORM, name, marks=AS_USER) for name in ('first of all', 'very last'))])
async def test_an_operation_puts_back_what_a_user_names(services, run, tmp_path, platform, unreadable, kind, given):
    """With every ability that takes the path, from the search to the restore, whether the user gives two paths themselves or one with *.
    An agent gets only a backup that it has made, and only the one of the same path. One agent has made none, so it restores nothing. On the
    platform of this machine the first agent does what its commands say, and what they return decides whether core reads the output. There
    the first or the last thing that the user names is also one that nobody can read: it takes nothing away from the others."""
    data_svc, planning_svc, path_trait = services['data_svc'], PlanningService(), '%s.sensitive.path' % kind
    things = [tmp_path / 'work' / name for name in ('one', 'two')]
    texts = {thing if kind == 'file' else thing / 'inside': 'before in %s' % thing.name for thing in things}
    for path, text in texts.items():
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
    named = [*things, tmp_path / 'work' / unreadable] if unreadable else things
    for thing in named[len(things):]:
        closed = thing if kind == 'file' else thing / 'inside'
        closed.parent.mkdir(exist_ok=True)
        closed.write_text('secret')
        closed.chmod(0)
    abilities = [ability for ability in await data_svc.locate('abilities') for executor in ability.executors
                 if executor.platform == platform and path_trait in _traits(executor.test)]
    backup_trait, = {config.target for ability in abilities for executor in ability.executors for parser in executor.parsers
                     for config in parser.parserconfigs if config.edge == 'has_backup'}
    names = [executor.name for executor in abilities[0].executors if executor.platform == platform]
    first, _, without = agents = [await data_svc.store(Agent(paw=paw, group='blue', platform=platform, executors=names, privilege='Elevated'))
                                  for paw in ('first', 'second', 'without')]
    source = await data_svc.store(Source(name='any', facts=[Fact(path_trait, str(tmp_path / 'work' / given))] if given else
                                         [Fact(path_trait, str(thing)) for thing in sorted(named)]))
    operation = Operation(name='any', agents=agents, adversary=Adversary(), planner=Planner(), source=source)
    await operation._init_source()

    restored = {}
    for change in ('after', None, None):  # the last two rounds are for the search and the restore
        for agent, ability in itertools.product(agents, abilities):
            for link in await planning_svc.generate_and_trim_links(agent, operation, [ability]):
                values, exit_code = {fact.trait: fact.value for fact in link.used}, 0
                if agent is first and platform == PLATFORM:
                    output = await run('sh', link.executor.test, values)
                    exit_code = _get_exit_code(tmp_path)
                else:
                    output = '' if agent is without else _report(link, [thing for thing in things if thing.match(values[path_trait])])
                if backup_trait in values:
                    restored.setdefault(agent.paw, []).append(values)
                _set_result(link, exit_code)
                link.finish = link.get_current_timestamp()
                operation.add_link(link)
                await link.parse(operation, BaseWorld.encode_string(output))
        for path in texts if change else ():
            path.write_text(change)
    of_path = {relationship.target.value: relationship.source.value for relationship in await operation.all_relationships()
               if relationship.edge == 'has_backup' and relationship.source.value in map(str, things)}
    made = {fact.value: fact.collected_by for fact in await operation.all_facts() if fact.trait == backup_trait and fact.value in of_path}
    assert len(made) == len(things) * (len(agents) - 1)
    assert {paw: sorted((values[path_trait], of_path[values[backup_trait]], made[values[backup_trait]]) for values in taken) for paw, taken in restored.items()} == \
        {agent.paw: [(str(thing), str(thing), [agent.paw]) for thing in things] for agent in agents if agent is not without}
    assert platform != PLATFORM or {path: path.read_text() for path in texts} == texts


async def test_an_operation_asks_every_requirement_of_the_plugin(services):
    """Each requirement by itself, for every ability that has it. What the user gave in the fact source, with the relationship that
    the requirement asks for, goes into the command. What only an agent has reported does not."""
    data_svc, knowledge_svc, planning_svc, asked, checked = services['data_svc'], services['knowledge_svc'], PlanningService(), set(), 0
    for ability in await data_svc.locate('abilities'):
        for requirement, executor in itertools.product(ability.requirements, ability.executors):
            if requirement.module not in REQUIREMENTS:
                continue
            checked += 1
            given, reported = '1%d' % checked, '2%d' % checked
            traits, others = set(_traits(executor.test)), [other.module for other in ability.requirements if other is not requirement]
            agent = await data_svc.store(Agent(paw='bluepaw', group='blue', platform=executor.platform, executors=[executor.name], privilege='Elevated'))
            source = await data_svc.store(Source(name='any', facts=[Fact(trait, given) for trait in traits]))
            operation = Operation(name='any', agents=[agent], adversary=Adversary(), planner=Planner(ignore_enforcement_modules=others), source=source)
            for trait in traits:
                await knowledge_svc.add_fact(Fact(trait, reported, source=operation.id))
            for match in requirement.relationship_match:
                await knowledge_svc.add_relationship(Relationship(Fact(match['source'], given), match.get('edge'), Fact(match.get('target'), given),
                                                                  origin=operation.id))
            links = await planning_svc.generate_and_trim_links(agent, operation, [ability])
            sources = {match['source'] for match in requirement.relationship_match}
            assert {fact.value for link in links for fact in link.used if fact.trait in sources} == {given}, (ability.ability_id, requirement.module)
            asked.add(requirement.module)
            await data_svc.remove('agents', dict(paw=agent.paw))
    assert asked == REQUIREMENTS - {BaseRequirement.__module__}
    assert checked >= 22, checked
