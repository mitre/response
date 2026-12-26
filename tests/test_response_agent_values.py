"""A value that an agent reports stays one value in the command that it goes into.

Run from the caldera root, e.g. ``python -m pytest plugins/response/tests``.
"""
import ast
import base64
import collections
import copy
import functools
import glob
import itertools
import json
import os
import pathlib
import pickle
import re
import resource
import shutil
import signal
import socket
import stat
import string
import subprocess
import sys
import uuid
from collections import namedtuple
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.objects.c_ability import Ability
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
from plugins.response.app.agent_values import BACKUP_TRAITS, FORMS, HASH_OR_BACKUP, LINE, PROCESS_GUID, TEXT, WHOLE_NUMBER, get_traits_from_user, has_form
from plugins.response.app.requirements import reported_by_agent
from plugins.response.app.requirements.base_requirement import BaseRequirement
from plugins.response.app.response_svc import HOSTS_ABILITY, ResponseService

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ABILITY_FILES = glob.glob(os.path.join(PLUGIN_DIR, 'data', 'abilities', '**', '*.yml'), recursive=True)
PARSERS, REQUIREMENTS = ({'plugins.response.app.%s.%s' % (kind, os.path.splitext(os.path.basename(path))[0])
                          for path in glob.glob(os.path.join(PLUGIN_DIR, 'app', kind, '*.py'))} for kind in ('parsers', 'requirements'))
KNOW_CRON_JOBS, FIND_CRON_JOBS = 'ba907d7a-b334-47e7-b652-4e481b5aa534', 'ee54384f-cfbc-4228-9dc1-cc5632307afb'
REMOVE_CRON_JOB = '32e563bb-ba06-4bcc-b817-fc2c434c0b66'
BACKUPS = '/tmp/sensitive_file_backups/'  # where the commands for sh keep the backups that they report
KEPT = '/tmp/sensitive_files_not_put_back.%d' % os.geteuid()  # where a backup is while a command of this user puts it back
LOCK, LOCK_ON_WINDOWS = '.sensitive_directory_restore', '.sdr'  # where a command works in a directory that it puts back
# What a backup is, by the end of its name.
WHOLE, EMPTY, PART = ('.whole', '.whole.tar.gz', '.whole.zip'), ('.empty',), ('.part.tar.gz', '.part.zip')
SYSTEM_FOLDERS = {'etc', 'home', 'root', 'tmp', 'var', 'Users'}  # that the commands for sh name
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
TAKES_TEXT = {'if', 'else', 'foreach', 'while', 'try', 'catch', 'function', 'return', 'echo', 'Add-Content', 'Compress-Archive', 'Copy-Item', 'Expand-Archive',
              'Get-ChildItem', 'Get-FileHash', 'Get-Item', 'Move-Item', 'New-Item', 'Out-Null', 'Remove-Item', 'Rename-Item', 'Test-Path', 'Unregister-ScheduledTask',
              'Where-Object', 'exit'}
METHODS = {'MoveTo'}  # of a file or a directory
# The programs that a command for sh with a reported text may start. The first take the text as an argument, also one that is only -,
# the others only do something else, because they read more than a text in it. The code does not tell this.
TAKES_ARGUMENT = {'cat', 'cp', 'crontab', 'find', 'ls', 'mkdir', 'mv', 'rm', 'rmdir', 'tar', 'touch'}
OTHER_PROGRAMS = {'awk', 'cut', 'gzip', 'id', 'mount', 'sed', 'sha256sum', 'shasum'}
# The options with which a program takes the next argument as it is, also one that begins with -. The code does not tell this.
TAKES_VALUE = {('crontab', '-u'), ('find', '-name')}
# How a command starts to put a file or a directory in a place. The code does not tell this.
PUTS = re.compile(r'\b(cp|mv|cat(?=[^;|]*>)|tar -x\w*|Copy-Item|Move-Item|Expand-Archive)\b')
SHELLS = [name for name in ('sh', 'bash', 'dash') if shutil.which(name)]
PLATFORM = 'darwin' if sys.platform == 'darwin' else 'linux'
AS_USER = pytest.mark.skipif(os.geteuid() == 0, reason='root can read and write every file')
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
    """Each command that a reported text stands in. It also calls no other method, because the test does not
    know what that does."""
    used = set()
    for command in {place.command for place in places if place.name in ('psh', 'pwsh') and FORMS.get(place.trait, TEXT) in (TEXT, LINE)}:
        words = {_get_word(command, start) for _, start in _read(command, 'psh')} - set(re.findall(r'\bfunction (\w+)', command))
        assert not {word for word in words if re.match(r'[A-Za-z%?&.]', word)} - TAKES_TEXT, NEW_PROGRAM % command
        assert set(re.findall(r'(?:::|\.)(\w+)\(', command)) <= METHODS, command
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
case "${0##*/}" in
  cat | mkdir) exec /bin/"${0##*/}" "$@" ;;  # without them a command does not come to its end
  sed) exec /bin/cat > /dev/null ;;  # what writes to it must not fail
esac
'''


def _write_program(path, text):
    path.write_text(text)
    path.chmod(0o755)


def _flatten(command):
    return BaseWorld.decode_bytes(BaseWorld.encode_string(command))


def _move(command, folder):
    """The command as the agent gets it, on one line, with folders of the test for the folders of the system. No other path may begin with
    a /, because the command would change it on this machine."""
    def move(match):
        os.makedirs(os.path.dirname('%s%s' % (folder, match.group())), exist_ok=True)
        return '%s%s' % (folder, match.group())

    command = _flatten(command)
    others = set(re.findall(r'''(?<=[\s"'=(])/(\w+)''', command)) - SYSTEM_FOLDERS - {'dev', 'proc'}
    assert not others, 'Add these to SYSTEM_FOLDERS: %s' % others
    return re.sub(r'(?<![\w}.])/(%s)\b[\w/.-]*' % '|'.join(SYSTEM_FOLDERS), move, command)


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
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([shutil.which(shell), '-c', built], cwd=work, env=dict(PATH=str(programs), CALLS=str(calls)), capture_output=True, timeout=60)
    files = [path for top in (system, work) for path in top.rglob('*') if path.is_file()]
    # An error has the number of a line, and bash can write a name in quotes of its own.
    errors = re.sub(r'(?m)(?<=: )(line )?\d+: ', '', result.stderr.decode())
    errors = re.sub(r"\$('(?:[^'\\]|\\.)*')", lambda quoted: ast.literal_eval('b' + quoted.group(1)).decode(), errors)
    effects = ['program ' + path.read_bytes().decode() for path in calls.iterdir()] + \
              ['file %s: %s' % (path, path.name != 'pid' and path.read_bytes().decode()) for path in files] + \
              ['output ' + result.stdout.decode(), 'errors ' + errors]
    return [effect.replace(str(folder), '') for effect in effects]


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_command_for_sh_does_the_same_with_every_value(places, tmp_path, shell):
    """Once with a plain word for each value, once with a value that has every odd character, each with an n after it: some shells
    print \\n as a new line, once with a value that looks like an option, and once with only -, which has a meaning of its own for some
    commands. Only the value itself is another one. What a path names is once a file, once a directory, and once nothing."""
    commands, used, takes_argument = {}, set(), set()
    for place in places:
        # A path stays in one directory, because a command can make something beside it
        odd_ones = ODD.replace('/', '') if place.trait.endswith('.path') else ODD
        rest = ''.join('%sn' % character for character in odd_ones if has_form(place.trait, 'x%sn' % character))
        if place.name == 'sh' and (rest or place.trait not in FORMS):
            commands.setdefault(place.command, {})[place.trait] = rest
    for number, (kind, (command, rests)) in enumerate(itertools.product(('file', 'directory', 'nothing'), commands.items())):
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


async def test_no_command_for_sh_compares_a_name_with_a_set_of_characters(executors):
    """BusyBox does not find a name with it that is not UTF-8. A command that moves files would then lose that one."""
    commands = [re.sub("'[^']*'", '', command) for command in _get_commands_for_sh(executors)]
    assert not [command for command in commands if re.search(r'\[[^\s\]]+\]', command)]
    assert len(commands) >= 40, len(commands)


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
AGENT, ERRORS, EXIT_CODE, STARTED = 'agent', 'agent/errors', 'agent/exit_code', 'agent/started'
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
# A program that changes something, also cat, because the shell has emptied a file for it. Before the one with the number STOP_AT everything
# that works for the command is killed, or this one only fails and says so.
STOPS = '''#!/bin/sh
printf x >> "$STARTED"
[ "$(wc -c < "$STARTED")" -ne "$STOP_AT" ] || { echo "${0##*/} has failed" >&2; $HOW; }
exec %s "$@"
'''
CHANGES_SOMETHING = ('cat', 'chmod', 'cp', 'mkdir', 'mv', 'rm', 'rmdir', 'tar', 'touch')
# cp and tar on a disk that has room for ROOM bytes of backups. What does not fit any more is missing.
SMALL_DISK = '''#!/bin/sh
to=; for argument; do case "$before${0##*/}" in -czf* | *cp) to=$argument ;; esac; before=$argument; done
%s "$@" || exit
[ "$to" ] || exit 0
room=$((ROOM - $(cat "$BACKUPS"/* | wc -c) + $(wc -c < "$to")))
[ "$(wc -c < "$to")" -gt "$room" ] || exit 0
[ "$room" -gt 0 ] || room=0
head -c "$room" "$to" > "$STARTED"
cat "$STARTED" > "$to"
echo 'No space left on device' >&2
exit 1
'''


@pytest.fixture
def run(tmp_path):
    """Run a command in a real shell with the real programs of this machine, and return its output. Its errors and its exit code
    are in files. With full_at no file gets larger than that: a program writes the first part and then gets an error, as on a full disk.
    With room all backups together get no larger than that. With stop_at the command is killed before that change, and with fail_at the
    program for that change fails."""
    programs, work = tmp_path / AGENT / 'programs', tmp_path / 'work'
    programs.mkdir(parents=True)
    work.mkdir()
    for name in ('getent', 'dscl', 'crontab', 'rm'):
        _write_program(programs / name, SYSTEM)
    for folder, text, names in (('stops', STOPS, CHANGES_SOMETHING), ('small', SMALL_DISK, ('cp', 'tar'))):
        (tmp_path / AGENT / folder).mkdir()
        for name in names:
            _write_program(tmp_path / AGENT / folder / name, text % (programs / name if name == 'rm' else shutil.which(name)))
    env = dict(HOME=str(tmp_path / AGENT), OLDPWD=str(tmp_path), FOLDER=str(tmp_path), CRONTAB=str(tmp_path / 'crontab'), PATH=os.pathsep.join([str(programs), os.environ['PATH']]))

    async def _run_command(shell, command, values=(), language=LANGUAGES[-1], full_at=None, room=None, stop_at=None, fail_at=None):
        def fill_disk():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (full_at, full_at))

        built, special = await _build(_move(command, tmp_path), dict(values), 'sh'), {}
        if room or stop_at or fail_at:
            (tmp_path / STARTED).write_text('')
            special = dict(ROOM=str(room), STOP_AT=str(stop_at or fail_at), HOW='kill -9 0' if stop_at else 'exit 1',
                           STARTED=str(tmp_path / STARTED), BACKUPS=str(_get_backups(tmp_path)),
                           PATH=os.pathsep.join([str(tmp_path / AGENT / ('small' if room else 'stops')), env['PATH']]))
        result = subprocess.run([shutil.which(shell), '-c', built], cwd=work, env=dict(env, LANG=language, **special), capture_output=True, timeout=60,
                                preexec_fn=fill_disk if full_at else None, start_new_session=bool(stop_at))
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


def _get_kept(folder):
    return pathlib.Path(_move(' ' + KEPT, folder).strip())


def _get_files(folder):
    """What is there. A backup can be at one of its two places."""
    kept, backups = _get_kept(folder), _get_backups(folder)
    return {backups / path.relative_to(kept) if path.is_relative_to(kept) else path: path.is_file() and path.read_bytes()
            for path in folder.rglob('*') if path.relative_to(folder).parts[0] != AGENT and path != kept}


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_command_changes_nothing_when_what_a_value_names_is_not_there(places, run, tmp_path, shell):
    """Each command for sh with a path or a user from a report. Once with a path that goes through a file, so that nobody can go there,
    also when mkdir says that it is there. Once with a path that is there, when nothing else is, for example the backup, and once when only
    the end of the backup is missing. A command that takes only a path has all that it needs then. No user has a crontab."""
    mkdir, backups = tmp_path / AGENT / 'programs' / 'mkdir', _get_backups(tmp_path)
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
            _write_program(mkdir, '#!/bin/sh\n%s' % ('' if 'file/value' in values.values() else 'exec /bin/mkdir "$@"\n'))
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


WATCHED_FILES = ('home/someone/.profile', 'Users/someone/.profile', 'etc/hosts')  # what a command watches or changes by itself
Case = namedtuple('Case', 'thing whole backup values')  # whole: the content that the backup has


def _write_watched(folder, text='before'):
    """Everything that a command can make a backup of, the same each time."""
    for path in folder.iterdir():
        if path.name not in (AGENT, 'crontab'):
            _remove(path)
    work = folder / 'work'
    (work / 'directory' / 'two words' / 'deep').mkdir(parents=True)
    (work / 'directory' / '.hidden' / '.deep').mkdir(parents=True)
    for path in (*(folder / name for name in WATCHED_FILES), work / 'file', work / 'directory' / 'inside', work / 'directory' / 'two words' / 'deep' / 'inside',
                 work / 'directory' / '.hidden' / 'inside', work / 'directory' / '.hidden' / '.inside',
                 work / 'directory' / '.hidden' / '.deep' / 'inside'):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (work / 'directory' / 'link').symlink_to('inside')


def _remove(path):
    if path.is_dir() and not path.is_symlink():
        for inside in (path, *path.rglob('*')):
            if inside.is_dir() and not inside.is_symlink():
                inside.chmod(0o700)
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _get_pairs(executors, platform=PLATFORM):
    """Each command for sh that makes a backup, with each one that puts such a backup back, a clean-up too."""
    restores = [(executor, command) for executor, command in _get_restores(executors, ['sh']) if executor.platform == platform]
    makers = [executor for _, executor in executors if executor.platform == platform and executor.name == 'sh']
    return [(maker, command) for executor, command in restores for maker in makers
            if {config.target for config in _get_backup_configs(maker)} & set(_traits(command)) or maker is executor and command in maker.cleanup]


async def _back_up(run, maker, command, folder, shell='sh', **limits):
    """What a command that puts something back gets from the one that has made the backup: what is watched, the backup, and the values."""
    given, before = {trait: folder / 'work' / trait.split('.')[0] for trait in _traits(maker.test)}, set(folder.rglob('*'))
    hosts = folder / 'etc' / 'hosts'
    whole = _get_contents(hosts)
    output = await run(shell, maker.test, given, **limits)
    if command in maker.cleanup:
        backup, = {path for path in set(folder.rglob('*')) - before if path.relative_to(folder).parts[0] != AGENT}
        return Case(hosts, whole, backup, {})
    for relationship in (await _parse(maker, None, output, _get_exit_code(folder))).relationships:
        thing, backup = pathlib.Path(relationship.source.value), relationship.target
        if thing in given.values() or str(thing.relative_to(folder)) in WATCHED_FILES:
            return Case(thing, _get_contents(thing), _get_backups(folder) / backup.value, {relationship.source.trait: str(thing), backup.trait: backup.value})
    raise AssertionError('No backup is reported by %s' % maker.test)


def _get_contents(thing):
    """The files of what is watched, by their names in it, without what nobody can read."""
    paths = [thing] if thing.is_file() else thing.rglob('*')
    return {str(path.relative_to(thing)): path.read_bytes() for path in paths if not path.is_symlink() and os.access(path, os.R_OK) and path.is_file()}


def _change(thing, text='after'):
    for path in ([thing] if thing.is_file() else [path for path in thing.rglob('*') if path.is_file()]):
        path.write_text(text)


def _get_backup(folder, case):
    """The backup where it is now: in the folder of the agent, or at one of the two places."""
    return next((path for path in (case.backup, _get_kept(folder) / case.backup.name) if path.exists()), None)


async def _clean_up(run, executors):
    """What an operation does at its end with the backups of everything that is watched."""
    for maker in {id(maker): maker for maker, command in _get_pairs(executors) if command not in maker.cleanup}.values():
        for command in maker.cleanup:
            await run('sh', command, {trait: 'gone' for trait in _traits(command)})


def _is_refused(folder, output):
    """The command has failed, and the only line that it has printed says why nothing was changed."""
    lines = (output + (folder / ERRORS).read_text()).splitlines()
    return _get_exit_code(folder) > 0 and len(lines) == 1 and re.match('Nothing was changed, because .+', lines[0])


# The states in which a backup cannot be put back. Each changes something and returns another path for the command, or nothing.
def _let_the_backup_be_gone(case):
    case.backup.unlink()


def _let_the_backup_be_empty(case):
    case.backup.write_bytes(b'')


def _cut_the_backup(case, part=0.5):
    content = case.backup.read_bytes()
    case.backup.write_bytes(content[:int(len(content) * part) if part < 1 else -1])


def _cut_the_backup_early(case):
    _cut_the_backup(case, 0.05)


def _cut_the_end_of_the_backup(case):
    _cut_the_backup(case, 1)


def _cut_the_backup_of_what_is_gone(case):
    _cut_the_backup(case)
    _remove(case.thing)


def _change_a_byte_of_the_backup(case, place=0.5):
    content = bytearray(case.backup.read_bytes())
    content[int(len(content) * place) if place > 0 else place] ^= 1
    case.backup.write_bytes(content)


def _change_the_checksum_of_the_backup(case):
    """The tar of macOS does not look at it. A changed byte elsewhere can still give files, but with another content."""
    _change_a_byte_of_the_backup(case, -6)


def _put_a_link_there(case, more=''):
    other = case.thing.with_name('elsewhere')
    case.thing.rename(other)
    case.thing.symlink_to(other)
    return '%s%s' % (case.thing, more)


def _put_another_kind_there(case):
    was_file = case.thing.is_file()
    _remove(case.thing)
    path = case.thing / 'inside' if was_file else case.thing
    path.parent.mkdir(exist_ok=True)
    path.write_text('after')


def _let_a_file_be_a_directory(case, name='inside'):
    """In what is hidden, because a restore puts the rest away as it is."""
    (case.thing / '.hidden' / name).unlink()
    (case.thing / '.hidden' / name).mkdir()
    (case.thing / '.hidden' / name / 'one').write_text('after')


def _take_the_place_beside_it(case):
    """Somebody has made a link with the name that the command uses, to a directory of somebody else."""
    other = case.thing.with_name('elsewhere')
    other.mkdir()
    (other / 'new').write_text('after')
    (case.thing / LOCK if case.thing.is_dir() else case.thing.with_name('.' + case.backup.name.replace('hosts_backup.whole', 'hosts_backup'))).symlink_to(other)


def _leave_a_restore_that_was_broken_off(case):
    (case.thing / LOCK / 'old').mkdir(parents=True)
    (case.thing / LOCK / 'pid').write_text(NO_PROCESS)
    (case.thing / LOCK / 'old' / 'inside').write_text('after')


def _let_another_restore_work(case):
    (case.thing / LOCK / 'new').mkdir(parents=True)
    (case.thing / LOCK / 'pid').write_text(str(os.getpid()))


def _close_the_directory_above(case):
    _remove(case.thing)
    case.thing.parent.chmod(0o555)


def _let_the_directory_above_be_gone(case):
    return str(case.thing.with_name('gone') / 'file')


NO_PROCESS = '99999999'
OF_EACH = (_let_the_backup_be_gone, _let_the_backup_be_empty, _put_a_link_there, _put_another_kind_there, _take_the_place_beside_it,
           *([_close_the_directory_above] if os.geteuid() else []))
OF_A_DIRECTORY = (_cut_the_backup, _cut_the_backup_early, _cut_the_end_of_the_backup, _change_a_byte_of_the_backup,
                  _change_the_checksum_of_the_backup, _cut_the_backup_of_what_is_gone,
                  _let_a_file_be_a_directory, functools.partial(_let_a_file_be_a_directory, name='.inside'), _leave_a_restore_that_was_broken_off,
                  _let_another_restore_work,
                  *(functools.partial(_put_a_link_there, more=more) for more in ('/', '//', '/.', '/./')))
DAMAGE = (_let_the_backup_be_gone, _let_the_backup_be_empty, *OF_A_DIRECTORY[:6])


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_backup_that_cannot_be_put_back_changes_nothing(executors, run, tmp_path, shell):
    """Each command for sh that puts a backup back, a clean-up too, after each command that makes such a backup, in each state in which it
    cannot do that. Every file has the content that it had, the command fails, and one line says why. After the clean-up of the operation
    the backup is still there, and it can be put back when what was wrong is gone."""
    wrong, checked = [], 0
    for maker, command in _get_pairs(executors):
        is_directory = 'directory.sensitive.path' in _traits(command)
        for state in OF_EACH + (OF_A_DIRECTORY if is_directory else (_let_the_directory_above_be_gone,) if command not in maker.cleanup else ()):
            _write_watched(tmp_path)
            case = await _back_up(run, maker, command, tmp_path, shell)
            _change(case.thing)
            other, mode = state(case), case.thing.parent.stat().st_mode
            before = _get_files(tmp_path)
            output = await run(shell, command, {**case.values, **{trait: other for trait in case.values if other and trait.endswith('.path')}})
            unchanged, checked = _get_files(tmp_path), checked + 1
            if unchanged != before or not _is_refused(tmp_path, output):
                wrong.append((state, command, output, (tmp_path / ERRORS).read_text(), set(unchanged.items()) ^ set(before.items())))
            if state in DAMAGE or wrong:
                continue
            await _clean_up(run, executors)
            case.thing.parent.chmod(mode | 0o700)
            for path in (case.thing, *case.thing.parent.glob('.*hosts_backup'), *case.thing.parent.glob('.%s' % case.backup.name)):
                _remove(path)
            await run(shell, command, case.values)
            if _get_contents(case.thing) != case.whole:
                wrong.append((state, 'not at the second time', command, (tmp_path / ERRORS).read_text()))
    assert not wrong
    assert checked >= 28, checked


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_full_disk_takes_nothing_away(executors, run, tmp_path, shell):
    """As above, when the disk is full before everything is ready. After the clean-up of the operation, and with room, the command does its
    work. The backup of an earlier version does not take what it replaces."""
    checked = 0
    for (maker, command), of_earlier_version in itertools.product(_get_pairs(executors), (False, True)):
        _write_watched(tmp_path, os.urandom(FULL_AT).hex())
        case = await _back_up(run, maker, command, tmp_path, shell)
        case = _give_the_name_of_an_earlier_version(case) if of_earlier_version else case
        _change(case.thing)
        before = _get_files(tmp_path)
        output = await run(shell, command, case.values, full_at=FULL_AT)
        assert _get_files(tmp_path) == before and _is_refused(tmp_path, output), (command, (tmp_path / ERRORS).read_text())
        await _clean_up(run, executors)
        await run(shell, command, case.values)
        assert _get_exit_code(tmp_path) == 0 and _get_contents(case.thing) == case.whole, command
        checked += 1
    assert checked >= 8, checked


def _give_the_name_of_an_earlier_version(case):
    """The name of a backup without what it is."""
    name = re.sub(r'\.(whole|part|empty)\b', '', case.backup.name)
    assert name != case.backup.name
    return case._replace(backup=case.backup.rename(case.backup.with_name(name)),
                         values={trait: value if trait.endswith('.path') else name for trait, value in case.values.items()})


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_backup_of_an_earlier_version_takes_nothing_away(executors, run, tmp_path, shell):
    """Nobody knows if such a backup is whole. It is put back, also twice. A file that it replaces is kept, each time with a name of its own,
    and in a directory everything stays that is not in the backup."""
    checked = 0
    for maker, command in _get_pairs(executors):
        _write_watched(tmp_path)
        case = _give_the_name_of_an_earlier_version(await _back_up(run, maker, command, tmp_path, shell))
        content, expected = case.backup.read_bytes(), dict(case.whole)
        for text in ('after', 'later'):
            _change(case.thing, text)
            if case.thing.is_dir():
                expected['two words/new'] = expected['new'] = text.encode()
                (case.thing / 'two words' / 'new').write_text(text)
                (case.thing / 'new').write_text(text)
            case.backup.write_bytes(content)  # the clean-up needs it only once
            await run(shell, command, case.values)
            assert _get_exit_code(tmp_path) == 0 and _get_contents(case.thing) == expected, (command, (tmp_path / ERRORS).read_text())
            assert case.thing.is_dir() or text.encode() in [path.read_bytes() for path in tmp_path.rglob('*replaced*')], command
            assert case.thing.is_dir() or 'is kept in' in (tmp_path / ERRORS).read_text()
        assert case.thing.is_dir() or len(list(tmp_path.rglob('*replaced*'))) == 2, command
        checked += 1
    assert checked >= 4, checked


def _get_pairs_and_closed(executors):
    """Each command that puts a file back also for one in a directory where nobody may write, because it writes over that file."""
    return [(maker, command, is_closed) for maker, command in _get_pairs(executors)
            for is_closed in (False, True)[:1 if 'directory.sensitive.path' in _traits(command) else 2]]


@pytest.mark.parametrize('old_name', [False, True])
async def test_a_command_that_is_killed_takes_nothing_away(executors, run, tmp_path, old_name):
    """Each command for sh that puts a backup back, a clean-up too, killed before each change that it makes. Everything from before is still
    there, or everything from the backup is in its place. The backup is there too, until the clean-up of the hosts file is done. The same
    holds when the command runs once more after that."""
    checked = 0
    for maker, command, is_closed in _get_pairs_and_closed(executors):
        for stop_at in range(1, 200):
            _write_watched(tmp_path)
            case = await _back_up(run, maker, command, tmp_path)
            case = _give_the_name_of_an_earlier_version(case) if old_name else case
            content = case.backup.read_bytes()
            _change(case.thing)
            for name in ('new', 'two words/new', '.hidden/new') if case.thing.is_dir() else ():
                (case.thing / name).write_text('new %s' % name)
            if is_closed:
                case.thing.parent.chmod(0o555)
            before = collections.Counter(_get_contents(case.thing).values())
            await run('sh', command, case.values, stop_at=stop_at)
            is_over = _get_exit_code(tmp_path) != -signal.SIGKILL
            for again in (False, True):
                if again:
                    await run('sh', command, case.values)
                there = _get_contents(case.thing)
                now = collections.Counter(path.read_bytes() for path in tmp_path.rglob('*')
                                          if path.is_file() and not path.is_symlink() and path.relative_to(tmp_path).parts[0] != AGENT)
                is_done = case.whole.items() <= there.items()
                assert is_done or not before - now, (stop_at, again, before - now, sorted(there), case.whole, command)
                backup = _get_backup(tmp_path, case)
                assert backup and backup.read_bytes() == content or is_done and not case.values, (command, stop_at, again)
            if is_over:
                break
            checked += 1
        assert is_over and _get_contents(case.thing).items() >= case.whole.items(), command
    assert checked >= 50, checked


@pytest.mark.parametrize('old_name', [False, True])
async def test_a_command_says_the_truth_when_a_program_fails(executors, run, tmp_path, old_name):
    """Each command for sh that puts a backup back, a clean-up too, when one after the other of the changes that it makes cannot be made. It
    only ends well when all is in its place. When it says that nothing was changed, that is so. Otherwise each file is still at its
    place, as it was or from the backup, and everything from before is still there."""
    said = collections.Counter()
    for maker, command, is_closed in _get_pairs_and_closed(executors):
        for fail_at in range(1, 200):
            _write_watched(tmp_path)
            case = await _back_up(run, maker, command, tmp_path)
            case = _give_the_name_of_an_earlier_version(case) if old_name else case
            _change(case.thing)
            for name in ('new', 'two words/new', '.hidden/new') if case.thing.is_dir() else ():
                (case.thing / name).write_text('new %s' % name)
            if is_closed:
                case.thing.parent.chmod(0o555)
            before, contents = _look_at(case.thing), collections.Counter(_get_contents(case.thing).values())
            output = await run('sh', command, case.values, fail_at=fail_at)
            there, line = _get_contents(case.thing), ((tmp_path / ERRORS).read_text().splitlines() or [''])[-1]
            is_done, what = case.whole.items() <= there.items(), (fail_at, line, sorted(there), command)
            if line.startswith('Nothing was changed, because '):
                assert _is_refused(tmp_path, output) and _look_at(case.thing) == before, (what, (tmp_path / ERRORS).read_text())
                said['nothing'] += 1
            elif is_done or not _get_exit_code(tmp_path):
                assert is_done, what
                said['done'] += 1
            else:
                assert re.match('Not (everything was )?put back[,:]', line) and set(there) >= set(case.whole), what
                now = collections.Counter(path.read_bytes() for path in tmp_path.rglob('*')
                                          if path.is_file() and not path.is_symlink() and path.relative_to(tmp_path).parts[0] != AGENT)
                assert not contents - now, what
                said['not all'] += 1
            if len((tmp_path / STARTED).read_text()) < fail_at:
                break
        assert not _get_exit_code(tmp_path), command
    assert said['done'] >= 10 and said['nothing'] >= 10 and said['not all'] >= 5, said


def _look_at(thing):
    """The kind, mode, time and content of everything in what is watched, without what a command has for its work there."""
    looks = {}
    for path in (thing, *(path for path in thing.rglob('*') if LOCK not in path.parts)):
        status = path.lstat()
        time = status.st_mtime_ns // 10 ** 9 if thing.is_dir() and path != thing else None  # macOS does not put back the time of the top
        looks[str(path.relative_to(thing))] = (stat.filemode(status.st_mode), time, os.readlink(path) if path.is_symlink() else path.is_file() and path.read_bytes())
    return looks


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_whole_backup_makes_it_as_it_was(executors, run, tmp_path, shell):
    """From each command for sh that makes a backup to each that puts it back: names, links, modes, times, also of a directory that nobody
    may write in. What is new is gone, apart from what is hidden at the top. No file that the commands made is left."""
    checked = 0
    for maker, command in _get_pairs(executors):
        _write_watched(tmp_path)
        directory = tmp_path / 'work' / 'directory'
        for number, name in enumerate(NAMES):
            (directory / name).mkdir(exist_ok=True)
            (directory / name / name).write_text(name)
            os.utime(directory / name / name, (number, number))
        for path, mode in ((directory, 0o750), (directory / NAMES[0], 0o555 if os.geteuid() else 0o755), (directory / 'inside', 0o640),
                           *((path, 0o666) for path in (tmp_path / 'work' / 'file', *map(tmp_path.joinpath, WATCHED_FILES)))):  # a copy has another one
            path.chmod(mode)
        os.utime(directory / 'two words', (1, 1))
        around, before = set(_get_files(tmp_path)) - {tmp_path / 'home/someone/.profile'}, _look_at(tmp_path / 'etc' / 'hosts')
        case = await _back_up(run, maker, command, tmp_path, shell)
        assert case.backup.name.endswith(WHOLE), case.backup
        around |= {path for path in _get_files(tmp_path) if path != case.backup or case.values}
        before = _look_at(case.thing) if case.values else before
        for path in list(case.thing.rglob('*')) if case.thing.is_dir() else ():
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
                (path / 'new').write_text('new') if '.hidden' not in path.parts else None
        _change(case.thing)
        if case.thing.is_dir():
            shutil.rmtree(case.thing / 'a*b')
            case.thing.chmod(0o755)
        await run(shell, command, case.values)
        assert not (tmp_path / ERRORS).read_text() and _get_exit_code(tmp_path) == 0, (command, (tmp_path / ERRORS).read_text())
        looks = _look_at(case.thing)
        assert not {path: (before.get(path), looks.get(path)) for path in {*before, *looks} if before.get(path) != looks.get(path)}, command
        assert set(_get_files(tmp_path)) ^ around == set() and not _get_kept(tmp_path).exists(), command
        checked += 1
    assert checked >= 4, checked


OTHER_GROUPS = [group for group in ([os.getegid() + 1] if os.geteuid() == 0 else os.getgroups()) if group != os.getegid()]
# cp for somebody who may not give a file to the owner or the group that it had.
CP_FOR_OTHERS = '''#!/bin/sh
%s "$@" || exit
for to; do :; done
%s "$to"
'''


@pytest.mark.parametrize('what', [pytest.param('owner', marks=pytest.mark.skipif(os.geteuid() != 0, reason='only root can give a file away')),
                                  pytest.param('group', marks=pytest.mark.skipif(not OTHER_GROUPS, reason='this user has only one group'))])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_file_that_is_put_back_belongs_to_the_same_ones(executors, run, tmp_path, shell, what):
    """Each command for sh that puts a file back, a clean-up too, when a new file cannot belong to whom the present one does. A program that
    reads the file through its group can still do that. A file that the agent may not write then stays as it is."""
    checked = 0
    for (maker, command), mode in itertools.product(_get_pairs(executors), (0o640, 0o440) if os.geteuid() else (0o640,)):
        if 'directory.sensitive.path' in _traits(command):
            continue
        _write_watched(tmp_path)
        case = await _back_up(run, maker, command, tmp_path, shell)
        _change(case.thing)
        os.chown(case.thing, *((os.geteuid() + 1, -1) if what == 'owner' else (-1, OTHER_GROUPS[0])))
        case.thing.chmod(mode)
        before = case.thing.stat()
        _write_program(tmp_path / AGENT / 'programs' / 'cp', CP_FOR_OTHERS % (shutil.which('cp'), 'chown %d' % os.geteuid() if what == 'owner' else 'chgrp %d' % os.getegid()))
        output = await run(shell, command, case.values)
        (tmp_path / AGENT / 'programs' / 'cp').unlink()
        now = case.thing.stat()
        assert (now.st_uid, now.st_gid, now.st_mode) == (before.st_uid, before.st_gid, before.st_mode), command
        assert not list(tmp_path.rglob('*replaced*')), command
        if mode == 0o440:
            assert _is_refused(tmp_path, output) and case.thing.read_text() == 'after', command
        else:
            assert _get_exit_code(tmp_path) == 0 and _get_contents(case.thing) == case.whole, (command, (tmp_path / ERRORS).read_text())
            assert not (tmp_path / ERRORS).read_text() and not _get_kept(tmp_path).exists(), command
        checked += 1
    assert checked >= 3, checked


@pytest.mark.parametrize('shell', SHELLS)
async def test_an_empty_file_has_a_backup_of_its_own_kind(executors, run, tmp_path, shell):
    """An empty file is empty again after the change. A copy that is empty for another reason is no backup, and one that is not empty any
    more is not put back."""
    checked = 0
    for maker, command in _get_pairs(executors):
        if 'directory.sensitive.path' in _traits(command):
            continue
        _write_watched(tmp_path, '')
        case = await _back_up(run, maker, command, tmp_path, shell)
        assert case.backup.name.endswith(EMPTY) and case.backup.stat().st_size == 0, case
        case.thing.write_text('after')
        case.backup.write_text('something')
        before = _get_files(tmp_path)
        assert _is_refused(tmp_path, await run(shell, command, case.values)) and _get_files(tmp_path) == before, command
        _get_backup(tmp_path, case).write_text('')
        await run(shell, command, case.values)
        assert _get_exit_code(tmp_path) == 0 and case.thing.read_text() == '', command

        _write_watched(tmp_path)
        _write_program(tmp_path / AGENT / 'programs' / 'cp', '#!/bin/sh\\nfor to; do :; done\\n: > "$to"\\n'.replace('\\n', '\n'))
        before = set(_get_files(tmp_path))
        output = await run(shell, maker.test, {trait: tmp_path / 'work' / 'file' for trait in _traits(maker.test)})
        (tmp_path / AGENT / 'programs' / 'cp').unlink()
        reported = [relationship.source.value for relationship in (await _parse(maker, None, output, _get_exit_code(tmp_path))).relationships]
        assert not [path for path in reported if pathlib.Path(path).exists() and pathlib.Path(path).stat().st_size], maker.test
        assert not [path for path in set(_get_files(tmp_path)) - before if path.is_file() and path.name.endswith(WHOLE) or path.name == 'hosts_copy'], maker.test
        checked += 1
    assert checked >= 3, checked


@pytest.mark.parametrize('platform', ['linux', 'darwin'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_what_does_not_fit_leaves_room_for_the_others(executors, run, tmp_path, shell, platform):
    """Each command for sh that reports a backup, on a disk that has no room for the first thing, but for all others. Nothing of the first
    is left, and it is not reported."""
    makers = [executor for _, executor in executors if executor.platform == platform and executor.name == 'sh' and _get_backup_configs(executor)]
    for maker in makers:
        _write_watched(tmp_path)
        things = [tmp_path / 'work' / trait.split('.')[0] / name for trait in _traits(maker.test) for name in ('1 large', '2', '3', '4')]
        if things:
            _remove(things[0].parent)
        else:
            things = [path for home in ('home/someone', 'Users/someone') for path in (tmp_path / home / '.bashrc', tmp_path / home / '.profile')]
        for thing in things:
            path = thing / 'inside' if 'directory.sensitive.path' in _traits(maker.test) else thing
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(os.urandom(2 ** 15).hex() if thing.name in ('1 large', '.bashrc') else thing.name)
        output = await run(shell, maker.test, {trait: things[0].parent / '*' for trait in _traits(maker.test)}, LANGUAGES[0], room=2 ** 12)
        assert 'No space left' in (tmp_path / ERRORS).read_text(), maker.test
        relationships = (await _parse(maker, None, output, _get_exit_code(tmp_path))).relationships
        reported = {pathlib.Path(relationship.source.value).name for relationship in relationships}
        assert '1 large' not in reported and '.bashrc' not in reported, maker.test
        assert reported >= ({'2', '3', '4'} if _traits(maker.test) else {'.profile'}), maker.test
        assert {path.name for path in _get_backups(tmp_path).iterdir()} == {relationship.target.value for relationship in relationships}, maker.test
    assert len(makers) >= 3, len(makers)


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_backup_that_was_cut_short_is_none(executors, run, tmp_path, shell):
    """Each command for sh that makes a backup, also for its own clean-up, when the disk is full before the backup is whole. No part of it is
    left, and a clean-up has nothing to put back."""
    pairs = _get_pairs(executors)
    for maker, command in pairs:
        _write_watched(tmp_path, os.urandom(FULL_AT).hex())
        before = set(tmp_path.rglob('*'))
        await run(shell, maker.test, {trait: tmp_path / 'work' / trait.split('.')[0] for trait in _traits(maker.test)}, full_at=FULL_AT)
        assert (tmp_path / ERRORS).read_text(), 'This command has not found the disk full: %s' % maker.test
        assert not [path for path in set(tmp_path.rglob('*')) - before if path.stat().st_size >= FULL_AT and path.is_file()], maker.test
        if command in maker.cleanup:
            now = _get_files(tmp_path)
            assert _is_refused(tmp_path, await run(shell, command)) and _get_files(tmp_path) == now, command
    assert len(pairs) >= 4, len(pairs)


# New names, hidden ones too, and on Linux also some that are not UTF-8.
NEW_NAMES = ['new', '.x', '..x', '...'] + [os.fsdecode(name) for name in (b'\xe9t', b'.\xe9t', b'..\xe9') if PLATFORM == 'linux']


def _add_new_files(directory):
    """In each of its directories, also in hidden ones. Returns their contents by their names."""
    names = [os.path.normpath(os.path.join(inside, name)) for name in NEW_NAMES for inside in ('.', 'two words', 'two words/deep', '.hidden', '.hidden/.deep')]
    for name in names:
        (directory / name).write_text('new')
    return dict.fromkeys(names, b'new')


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_whole_backup_takes_away_only_what_can_be_seen(executors, run, tmp_path, shell):
    """What is new, whatever its name: it stays when it is hidden at the top of the directory or in something hidden there."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    _write_watched(tmp_path)
    case = await _back_up(run, maker, command, tmp_path, shell)
    assert case.backup.name.endswith(WHOLE), case.backup
    _change(case.thing)
    new = _add_new_files(case.thing)
    await run(shell, command, case.values)
    assert _get_exit_code(tmp_path) == 0 and _get_contents(case.thing) == {**case.whole, **{name: text for name, text in new.items() if name.startswith('.')}}


@pytest.mark.parametrize('what', [pytest.param('closed', marks=AS_USER), pytest.param('closed directory', marks=AS_USER), 'socket'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_directory_keeps_what_its_backup_does_not_have(executors, run, tmp_path, monkeypatch, shell, what):
    """Something in the directory that cannot be packed, as the first, in the middle and as the last. The backup says so. What is in it is
    put back, and everything else stays, whatever its name."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    for name in ('0', 'm', 'z', 'two words/m'):
        _write_watched(tmp_path)
        directory = tmp_path / 'work' / 'directory'
        for other in 'bn':
            (directory / other).write_text('before')
        whole, odd = _get_contents(directory), directory / name
        if what == 'socket':
            monkeypatch.chdir(odd.parent)  # the name of a socket is short
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(odd.name)
        else:
            closed = odd / 'inside' if what == 'closed directory' else odd
            closed.parent.mkdir(exist_ok=True)
            closed.write_text('secret')
            odd.chmod(0)
        case = await _back_up(run, maker, command, tmp_path, shell)
        assert case.backup.name.endswith(PART), (name, case.backup)
        for path in whole:
            (directory / path).write_text('after')
        new = _add_new_files(directory)
        await run(shell, command, case.values)
        assert _get_exit_code(tmp_path) == 0 and 'may not hold everything' in (tmp_path / ERRORS).read_text(), (name, (tmp_path / ERRORS).read_text())
        if what == 'socket':
            assert odd.is_socket()
        else:
            assert stat.S_IMODE(odd.stat().st_mode) == 0
            odd.chmod(0o700)
            assert closed.read_text() == 'secret'
            _remove(odd)
        assert _get_contents(directory) == {**whole, **new}, name


@pytest.mark.parametrize('says', ['cat', 'mount'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_directory_with_a_disk_in_it_stays_as_it_is(executors, run, tmp_path, shell, says):
    """What is on another disk cannot be renamed. The list of the disks is in /proc, where a space is \\040, or it comes from mount."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    path_trait, = _traits(maker.test)
    for inside, name in itertools.product(('', 'two words'), (b'two words', b'one\\two', b'\xe9')):
        _write_watched(tmp_path)
        directory = tmp_path / 'work' / 'directory' / inside
        backup = (await run(shell, maker.test, {path_trait: directory})).strip().split('>')[-1]
        disk = os.path.join(os.fsencode(os.path.realpath(directory)), name)
        lines = {'mount': b'disk on / (any)\ndisk on %s (any)\n' % disk,
                 'cat': b'disk / any rw 0 0\ndisk %s any rw 0 0\n' % disk.replace(b'\\', b'\\134').replace(b' ', b'\\040')}[says]
        (tmp_path / AGENT / 'disks').write_bytes(lines)
        show = 'exec /bin/cat "$HOME/disks"'
        _write_program(tmp_path / AGENT / 'programs' / 'mount', '#!/bin/sh\n%s\n' % (show if says == 'mount' else 'exit 1'))
        _write_program(tmp_path / AGENT / 'programs' / 'cat', '#!/bin/sh\n[ "$1" != /proc/self/mounts ] || %s\nexec /bin/cat "$@"\n' % (show if says == 'cat' else 'exit 1'))
        _change(directory)
        before = _get_files(tmp_path)
        output = await run(shell, command, {path_trait: directory, 'directory.sensitive.backup': backup})
        assert backup and _is_refused(tmp_path, output) and _get_files(tmp_path) == before, (disk, (tmp_path / ERRORS).read_text())
        assert 'something is mounted' in (tmp_path / ERRORS).read_text()


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_directory_with_something_that_cannot_be_moved_stays_as_it_is(executors, run, tmp_path, shell):
    """The last thing that would be put aside. The others are in their places again, and no rest is there."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    _write_watched(tmp_path)
    case = await _back_up(run, maker, command, tmp_path, shell)
    _change(case.thing)
    last = sorted(path for path in case.thing.iterdir() if not path.name.startswith('.'))[-1]
    _write_program(tmp_path / AGENT / 'programs' / 'mv', '#!/bin/sh\n[ "$2" != "%s" ] || exit 1\nexec /bin/mv "$@"\n' % last)
    before = _get_files(tmp_path)
    assert _is_refused(tmp_path, await run(shell, command, case.values)) and _get_files(tmp_path) == before, (tmp_path / ERRORS).read_text()


@pytest.mark.skipif(PLATFORM != 'darwin', reason='only macOS has these rules')
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_directory_that_nobody_may_delete_leaves_no_rest(executors, run, tmp_path, shell):
    """The backup has the rule too. Whether it can be put back or not, the place where the command works is gone after that."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    for inside in ('two words', 'two words/deep'):
        _write_watched(tmp_path)
        closed = tmp_path / 'work' / 'directory' / inside
        subprocess.run(['chmod', '+a', 'everyone deny delete', str(closed)], check=True)
        try:
            case = await _back_up(run, maker, command, tmp_path, shell)
            _change(case.thing)
            before = _get_contents(case.thing)
            output = await run(shell, command, case.values)
            assert not (case.thing / LOCK).exists(), (inside, (tmp_path / ERRORS).read_text())
            assert _get_contents(case.thing) == (before if _is_refused(tmp_path, output) else case.whole), inside
        finally:
            subprocess.run(['chmod', '-RN', str(tmp_path / 'work')], check=True)


@pytest.mark.parametrize('watched', ['tmp', BACKUPS.strip('/'), KEPT.strip('/'), 'work/../tmp', 'work/link', 'tmp/'])
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_directory_with_the_backups_in_it_stays_as_it_is(executors, run, tmp_path, shell, watched):
    """The backup would be put away with the rest of the directory. Also when the command runs once more."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    path_trait, = _traits(maker.test)
    _write_watched(tmp_path)
    _get_backups(tmp_path).mkdir(parents=True, exist_ok=True)
    (tmp_path / 'work' / 'link').symlink_to(tmp_path / 'tmp')
    _get_kept(tmp_path).mkdir(mode=0o700)
    (_get_kept(tmp_path) / 'kept').write_text('before')
    for folder in (tmp_path / 'tmp', _get_backups(tmp_path)):
        (folder / 'inside').write_text('before')
    output = await run(shell, maker.test, {path_trait: tmp_path / 'tmp'})
    name = output.strip().split('>')[-1]
    assert name, (tmp_path / ERRORS).read_text()
    for folder in (tmp_path / 'tmp', _get_backups(tmp_path)):
        (folder / 'inside').write_text('after')
    before = _get_files(tmp_path)
    for _ in range(2):
        output = await run(shell, command, {path_trait: '%s/%s' % (tmp_path, watched), 'directory.sensitive.backup': name})
        assert _is_refused(tmp_path, output) and _get_files(tmp_path) == before, (tmp_path / ERRORS).read_text()


async def test_a_restore_that_was_broken_off_early_blocks_nothing(executors, run, tmp_path):
    """While a restore is there, no backup is made of it, and a backup that has one in it is not put back. When it had changed nothing and
    is not at work any more, the next one takes its place."""
    (maker, command), = [pair for pair in _get_pairs(executors) if 'directory.sensitive.path' in _traits(pair[1])]
    _write_watched(tmp_path)
    case = await _back_up(run, maker, command, tmp_path)
    _change(case.thing)
    (case.thing / LOCK / 'new' / 'closed').mkdir(parents=True)
    (case.thing / LOCK / 'new' / 'inside').write_text('half')
    path_trait, = _traits(maker.test)
    assert not await run('sh', maker.test, {path_trait: case.thing}) and 'No backup of' in (tmp_path / ERRORS).read_text()
    subprocess.run(['tar', '-czf', str(_get_backups(tmp_path) / 'odd.whole.tar.gz'), '.'], cwd=case.thing, check=True)
    (case.thing / LOCK / 'pid').write_text(NO_PROCESS)
    (case.thing / LOCK / 'new' / 'closed').chmod(0)
    await run('sh', command, case.values)
    assert _get_exit_code(tmp_path) == 0 and _get_contents(case.thing) == case.whole, (tmp_path / ERRORS).read_text()
    before = _get_files(tmp_path)
    assert _is_refused(tmp_path, await run('sh', command, {**case.values, 'directory.sensitive.backup': 'odd.whole.tar.gz'}))
    assert _get_files(tmp_path) == before


@AS_USER
@pytest.mark.parametrize('shell', SHELLS)
async def test_a_file_in_a_closed_directory_is_put_back_or_stays(executors, run, tmp_path, shell):
    """The file can be written, but nothing can be made beside it. When the disk is full then, it has its content again."""
    checked = 0
    for maker, command in _get_pairs(executors):
        if 'directory.sensitive.path' in _traits(command):
            continue
        for full_at in (None, FULL_AT):
            _write_watched(tmp_path, os.urandom(FULL_AT).hex())
            case = await _back_up(run, maker, command, tmp_path, shell)
            before = case.whole['.'].decode()
            case.thing.write_text('after')
            if case.thing.parent == tmp_path / 'work':
                (tmp_path / 'closed').mkdir()
                case = case._replace(thing=case.thing.rename(tmp_path / 'closed' / 'file'))
                case.values.update({trait: str(case.thing) for trait in case.values if trait.endswith('.path')})
            case.thing.parent.chmod(0o555)
            await run(shell, command, case.values, full_at=full_at)
            case.thing.parent.chmod(0o755)
            assert (_get_exit_code(tmp_path) == 0) == (not full_at), (command, (tmp_path / ERRORS).read_text())
            assert case.thing.read_text() == ('after' if full_at else before), command
            assert not case.values or _get_backup(tmp_path, case).read_text() == before
        checked += 1
    assert checked >= 3, checked


@pytest.mark.parametrize('shell', SHELLS)
async def test_a_place_for_backups_that_is_not_our_own_is_not_used(executors, run, tmp_path, shell):
    """Another user of the computer can make a link with that name first. Nothing goes there, also when the command changes nothing."""
    for maker, command in _get_pairs(executors):
        _write_watched(tmp_path)
        case = await _back_up(run, maker, command, tmp_path, shell)
        other = tmp_path / 'elsewhere'
        _put_another_kind_there(case)
        other.mkdir()
        _get_kept(tmp_path).parent.mkdir(exist_ok=True)
        _get_kept(tmp_path).symlink_to(other)
        assert _is_refused(tmp_path, await run(shell, command, case.values)) and not list(other.iterdir()), command
        _remove(case.thing)
        await run(shell, command, case.values)
        assert _get_contents(case.thing) == case.whole and not list(other.iterdir()), command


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


def _without_functions(command):
    """What a command for PowerShell does by itself, in its order."""
    read, at = _read(command, 'psh'), 0
    kept = ''
    while match := re.compile(r'function \w+(\([^)]*\))? \{').search(command, at):
        kept, depth = kept + command[at:match.start()], len(read[match.start()][0])
        at = next(index for index in range(match.end(), len(command)) if len(read[index][0]) == depth) + 1
    return kept + command[at:]


def _get_missing_step(command, steps):
    """The first of these parts of a command that does not come after the others, or nothing. White space does not count."""
    command, at = ''.join(command.split()), 0
    for step in [''.join(step.split()) for step in steps]:
        if step not in command[at:]:
            return step
        at = command.index(step, at) + len(step)


# What a command for PowerShell does to lose nothing, in its order. Nobody can run it here, so that each of these steps is only sure to be
# there when it stands in one of these lists. $backup -like and $name -like say what kind of backup it is.
WAYS_BACK = {
    'a file': [
        '$there = Get-Item -LiteralPath $filepath -Force -EA silentlycontinue; ',
        "if ($there -and ($there.PSIsContainer -or $there.LinkType -eq 'SymbolicLink')) { stop_here ",
        'Copy-Item -LiteralPath $backup -Destination $new -Force -EA silentlycontinue; if (-not $?) { stop_here ',
        "if ($there -and ", " -notlike '*.whole' -and ", " -notlike '*.empty') { ", 'replaced$number") { ', '$number = $number + 1; }; $saved = ',
        'Copy-Item -LiteralPath $filepath -Destination $saved -Force -EA silentlycontinue; if (-not $?) { stop_here ',
        'Copy-Item -LiteralPath $new -Destination $filepath -Force -EA silentlycontinue; if (-not $?) { echo "Not put back: ', 'exit 1; }; ',
        'Remove-Item -LiteralPath $new -Force'],
    'a directory': [
        '$there = Get-Item -LiteralPath $directory -Force -EA silentlycontinue; ',
        '$holds = $there.FullName -eq $backups -or $there.FullName -eq $kept -or (Get-ChildItem -LiteralPath $directory -Recurse -Force -Filter $name -EA silentlycontinue); ',
        'if ($holds) { stop_here ', '(Get-FileHash -LiteralPath $backup).Hash -ne $matches[1]) { stop_here ',
        'if ($there -and (-not $there.PSIsContainer -or $links -contains $there.LinkType)) { stop_here ',
        'if (Get-ChildItem -LiteralPath $directory -Recurse -Force -EA silentlycontinue | Where-Object { $links -contains $_.LinkType }) { stop_here ',
        'if (Test-Path -LiteralPath $stage) { stop_here ', 'if (-not $made) { stop_here ',
        'if (-not (Test-Path -LiteralPath "$stage\\old")) { undo ',
        'try { Expand-Archive -LiteralPath $backup -DestinationPath "$stage\\new" -ErrorAction Stop; } catch { undo ',
        'if (Test-Path -LiteralPath "$stage\\new\\%s") { undo ' % LOCK_ON_WINDOWS,
        "if ($name -like '*.whole.zip') { foreach ($thing in @(Get-ChildItem -LiteralPath $directory | Where-Object { $_.Name -ne '%s' })) { "
        'if (-not (move_it $thing "$stage\\old\\$($thing.Name)")) { undo ' % LOCK_ON_WINDOWS,
        'ask_if_it_fits "$stage\\new" $directory; put_back "$stage\\new" $directory "$stage\\old"; Remove-Item -LiteralPath $stage -Recurse'],
}
FUNCTIONS_FOR_A_DIRECTORY = [
    'function move_it($thing, $to) { try { $thing.MoveTo($to); return $true; } catch { return $false; }; }; ',
    'function move_back { foreach ($thing in @(Get-ChildItem -LiteralPath "$stage\\old" -Force -EA silentlycontinue)) { '
    'if (-not (Test-Path -LiteralPath "$directory\\$($thing.Name)")) { move_it $thing "$directory\\$($thing.Name)" ',
    'function fail($why) { move_back; echo "Not everything was put back, because $why. ', 'exit 1; }; ',
    'function undo($why) { move_back; if (Get-ChildItem -LiteralPath "$stage\\old" -Force -EA silentlycontinue) { fail $why; }; Remove-Item -LiteralPath $stage ', 'stop_here ',
    'function ask_if_it_fits($from, $to) { foreach ($thing in @(Get-ChildItem -LiteralPath $from -Force)) { $other = Get-Item -LiteralPath "$to\\$($thing.Name)" -Force ',
    'if ($other -and $other.PSIsContainer -ne $thing.PSIsContainer) { undo ', 'if ($other -and $thing.PSIsContainer) { ask_if_it_fits $thing.FullName $other.FullName; }',
    'function put_back($from, $to, $aside) { foreach ($thing in @(Get-ChildItem -LiteralPath $from -Force)) { $place = "$to\\$($thing.Name)"; if ($thing.PSIsContainer) { ',
    'if (-not (Test-Path -LiteralPath $place)) { fail ', 'put_back $thing.FullName $place "$aside\\$($thing.Name)"; } else { ',
    'if (Test-Path -LiteralPath $place) { New-Item -ItemType Directory -Force -Path $aside ', 'if (-not (move_it (Get-Item -LiteralPath $place -Force ', ' $replaced)) { fail ',
    'if (-not (move_it $thing $place)) { if ((Test-Path -LiteralPath $replaced) -and -not (Test-Path -LiteralPath $place)) { '
    'move_it (Get-Item -LiteralPath $replaced -Force ', ' $place | Out-Null; }; fail ']
WITH_A_NAME = ['if ($backup -ne "$kept\\$name") { New-Item -ItemType Directory -Force -Path $kept | Out-Null; Move-Item -LiteralPath $backup -Destination "$kept\\$name" ',
               'if ($?) { $backup = "$kept\\$name"; }', 'Remove-Item -LiteralPath $',
               'if ($backup -eq "$kept\\$name") { Move-Item -LiteralPath $backup -Destination "$backups\\$name" ',
               'if (-not $?) { Remove-Item -LiteralPath $backup ',
               'if (-not (Get-ChildItem -LiteralPath $kept -Force -EA silentlycontinue)) { Remove-Item -LiteralPath $kept -Force ']
# The question whether a backup is there, and empty only when its name says so. The code asks it in one of these ways.
IS_NOT_THERE = {"if (-not $file -or ($backup -like '*.empty') -eq ($file.Length -gt 0)) { ": '$file = Get-Item -LiteralPath $backup -Force -EA silentlycontinue; ',
                'if (-not (is_good $backup)) { ': 'function is_good($path) { $file = Get-Item -LiteralPath $path -Force -EA silentlycontinue; '
                                                  "return ($file -and (($name -like '*.empty') -ne ($file.Length -gt 0))); }",
                'if (-not (Get-Item -LiteralPath $backup -Force -EA silentlycontinue).Length) { ': ''}
# Compress-Archive leaves out what is hidden, so that the count of the files must have it.
ZIP_IS_WHOLE = ['if (Test-Path -LiteralPath "$directory\\%s") { Write-Error "No backup of ' % LOCK_ON_WINDOWS, 'return; }; ',
                '$failed = $null; $unread = $null; ', '$visible = @(Get-ChildItem -LiteralPath $directory -ErrorVariable +unread); ',
                'Get-ChildItem -LiteralPath $_.FullName -Recurse -Force -ErrorVariable +unread; ', '$files = @($inside | Where-Object { -not $_.PSIsContainer }); ',
                'Compress-Archive -LiteralPath $visible.FullName -DestinationPath $zip -ErrorVariable failed; } catch { $failed = $_; ',
                "[System.IO.Compression.ZipFile]::OpenRead($zip); ", "$end = 'part'; } catch { $end = ''; }; "]


async def test_a_powershell_command_sets_what_it_reads_and_reads_what_it_sets(executors):
    """Each command for PowerShell that makes a backup or puts one back. PowerShell takes a name that nobody has set for nothing, without an
    error. A name that nobody reads belongs to a question that is not asked."""
    commands = {command for executor, command in _get_restores(executors, ['psh', 'pwsh'])} | \
        {executor.test for _, executor in executors if executor.name in ('psh', 'pwsh') and _get_backup_configs(executor)}
    for command in map(_flatten, commands):
        sets = r'(?i)(\$(\w+) = |-ErrorVariable \+?(\w+)|foreach \(\$(\w+) in )'
        has = {name.lower() for names in re.findall(sets, command) for name in names[1:] if name} | \
            {name.lower() for names in re.findall(r'function \w+\(([^)]*)\)', command) for name in re.findall(r'\w+', names)}
        reads = {name.lower() for name in re.findall(r'\$(\w+)', re.sub(sets, '', command))} - {'_', 'null', 'true', 'false', 'matches', 'profile', 'pshome'}
        assert has == reads, command
        functions = re.findall(r'function (\w+)', command)
        assert not [name for name in functions if len(re.findall(r'\b%s\b' % name, command)) < 2], command
    assert len(commands) >= 6, len(commands)


async def test_a_powershell_command_looks_at_a_backup_before_it_changes_something(executors):
    """Each command for PowerShell that puts a backup back, also a clean-up. PowerShell is not here to run it, so this asks for one way
    to write it: the look at the size of the backup comes first, what is unpacked goes to a place of its own, what is copied or moved is
    followed by the question whether that has worked, and only what the command has made is removed."""
    restores, own = _get_restores(executors, ['psh', 'pwsh']), {'$stage', '$new', '$saved', '$backup', '$kept'}
    for command in [_flatten(command) for _, command in restores]:
        steps = _without_functions(command)
        look = re.search(r'stop_here "the backup \$backup is missing or (empty|\$wrong)"', steps)
        change = re.search(r'\b(Copy|Move|Remove|Rename|New)-Item\b|Expand-Archive', steps)
        assert look and change and look.start() < change.start(), command
        assert [asked for asked, before in IS_NOT_THERE.items() if steps[:look.start()].endswith(asked) and not _get_missing_step(command, [before])], command
        assert re.search(r'function stop_here\(\$why\) \{.*echo "Nothing was changed, because \$why\.";\s*exit 1;\s*\};', command), command
        removed = re.findall(r'Remove-Item (?:-LiteralPath )?(\S+)', command)
        assert removed and set(removed) <= own, command
        for match in re.finditer(r'\b(Copy|Move)-Item ([^;]*);(\s*\}?;?\s*)(if \((?:-not )?\$\?\))?', command):
            assert match.group(4), (match.group(), command)
        # Move-Item may read [ in its destination as a pattern, and a[1] would replace a1. So it only gets names that the plugin has made.
        assert set(re.findall(r'\bMove-Item [^;]*-Destination (\S+)', command)) <= {'"$kept\\$name"', '"$backups\\$name"'}, command
        for unpacked in re.finditer(r'Expand-Archive', command):
            assert re.match(r'Expand-Archive -LiteralPath \$backup -DestinationPath "\$stage\\new" -ErrorAction Stop;\s*\} catch \{\s*undo ', command[unpacked.start():]), command
            assert re.search(r'try \{\s*$', command[:unpacked.start()]), command
            only_whole = steps.index("if ($name -like '*.whole.zip')")
            assert steps.index('undo "the backup cannot be unpacked whole"') < only_whole < steps.index('move_it $thing "$stage\\old\\'), command
        assert "'SymbolicLink'" in command, command
        is_directory = 'Expand-Archive' in command
        assert not _get_missing_step(steps, WAYS_BACK['a directory' if is_directory else 'a file']), command
        assert not is_directory or not _get_missing_step(command, FUNCTIONS_FOR_A_DIRECTORY), command
        assert '$name' not in command or not _get_missing_step(steps, WITH_A_NAME), command
    assert len(restores) >= 3, len(restores)


async def test_a_powershell_command_keeps_or_reports_a_copy_only_when_it_has_worked(executors):
    """Each command for PowerShell that makes a backup, also when its clean-up puts it back. PowerShell is not here to run it, so this asks for
    one way to write it: a copy counts only when it has worked and has a size, or the file has none, and otherwise it is removed. A name
    is reported only when the backup has got it. An archive is whole only when nothing was left out."""
    of_clean_up = [executor for executor, command in _get_restores(executors, ['psh', 'pwsh']) if command in executor.cleanup]
    makers = of_clean_up + [executor for _, executor in executors if executor.name in ('psh', 'pwsh') and _get_backup_configs(executor)]
    for command in [_flatten(executor.test) for executor in makers]:
        assert len(re.findall(r'Copy-Item|Compress-Archive', command)) == 1, command
        if 'Copy-Item' in command:
            assert re.search(r'Copy-Item -LiteralPath \S+ -Destination (\S+);\s*if \(\$\? -and \(\(Get-Item -LiteralPath \1 -Force\)\.Length -or -not [^{]*\.Length\)\) \{'
                             r'.*Rename-Item -LiteralPath \1 .*\} else \{ Remove-Item -LiteralPath \1 -Force -EA silentlycontinue; \};', command), command
            assert re.search(r"if \(-not [^{]*\.Length\) \{ \$end = 'empty'; \};", command), command
        else:
            condition = re.search(r'if \(([^{]*(?:\{[^}]*\})[^{]*)\) \{\s*\$end = \'whole\';', command).group(1)
            for question in ('$end', '-not $failed', '-not $unread', '-not ($inside | Where-Object { $links -contains $_.LinkType })',
                             '$packed.Count -eq $files.Count', '$size -eq '):
                assert question in condition, (question, command)
            assert re.search(r'\} else \{\s*Remove-Item -LiteralPath \$zip -Force', command) and LOCK_ON_WINDOWS in command, command
            assert command.count("'whole'") == 1 and not _get_missing_step(command, ZIP_IS_WHOLE), command
            assert len(re.findall(r'\+unread', command)) == len(re.findall('Get-ChildItem', command[command.index('$unread = $null'):])) == 2, command
        names = re.findall(r'''if \(\$\?\) \{ \$output = "\$\(\$output\)[^>]*>([^`]*)`n"; \};''', command)
        assert len(names) == command.count('$output = "') == (command not in [_flatten(executor.test) for executor in of_clean_up]), command
        assert all(name in re.findall(r'-NewName "?([^";]*)', command) for name in names), command
        ends = {'.' + end for end in re.findall(r"\$end = '(\w+)'", command)}
        assert ends == ({'.whole', '.empty'} if 'Copy-Item' in command else {'.whole', '.part'}), command
    assert len(makers) >= 4, len(makers)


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
    What stands in LEFT_OUT is not reported, and nothing else is reported or changed in its place."""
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
            assert _get_content(pathlib.Path(path)) == before, way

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


@pytest.mark.parametrize('kind, given', [('file', '*'), ('file', None), ('directory', '*'), ('directory', None)])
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
    the requirement asks for, goes into the command. What only an agent has reported does not, also not with another relationship."""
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
            report = Link(command='', paw=agent.paw, ability=MagicMock(ability_id='any'), executor=executor)
            operation.add_link(report)
            for match in requirement.relationship_match:
                relationship = Relationship(Fact(match['source'], given), match.get('edge'), Fact(match.get('target'), given), origin=operation.id)
                report.relationships.append(relationship)
                await knowledge_svc.add_relationship(relationship)
                for edge, target in (('other', match.get('target')), (match.get('edge'), 'other')) if match.get('edge') else ():
                    relationship = Relationship(Fact(match['source'], reported), edge, Fact(target, given), origin=operation.id)
                    report.relationships.append(relationship)
                    await knowledge_svc.add_relationship(relationship)
            links = await planning_svc.generate_and_trim_links(agent, operation, [ability])
            sources = {match['source'] for match in requirement.relationship_match}
            assert {fact.value for link in links for fact in link.used if fact.trait in sources} == {given}, (ability.ability_id, requirement.module)
            asked.add(requirement.module)
            await data_svc.remove('agents', dict(paw=agent.paw))
    assert asked == REQUIREMENTS - {BaseRequirement.__module__}
    assert checked >= 22, checked


async def test_only_an_agent_gets_a_backup_that_has_made_it_and_seen_the_change(services):
    """Each ability that takes a backup asks both, whatever it is. Two agents have a backup of the same path, and one of them has reported
    the change. The report still counts after a restart of the server."""
    data_svc, planning_svc, checked = services['data_svc'], PlanningService(), 0
    for ability in await data_svc.locate('abilities'):
        for executor in ability.executors:
            for backup_trait in set(_traits(executor.test)) & set(BACKUP_TRAITS):
                path_trait, = set(_traits(executor.test)) - {backup_trait}
                asks = [(requirement.module, match['source']) for requirement in ability.requirements for match in requirement.relationship_match]
                assert (reported_by_agent.__name__, path_trait) in asks and ('plugins.stockpile.app.requirements.paw_provenance', backup_trait) in asks
                agents = [await data_svc.store(Agent(paw=paw, group='blue', platform=executor.platform, executors=[executor.name], privilege='Elevated'))
                          for paw in ('first', 'second')]
                source = await data_svc.store(Source(name='any', facts=[Fact(path_trait, '/any')]))
                operation = Operation(name='any', agents=agents, adversary=Adversary(), planner=Planner(), source=source)
                await operation._init_source()
                for agent, (edge, target) in itertools.product(agents, (('has_backup', backup_trait), ('has_property', 'has_been_modified'))):
                    link = Link(command='', paw=agent.paw, ability=ability, executor=executor)
                    operation.add_link(link)
                    if edge == 'has_backup' or agent is agents[1]:
                        value = agent.paw if edge == 'has_backup' else 'True'
                        await link.create_relationships([Relationship(Fact(path_trait, '/any'), edge, Fact(target, value))], operation)
                for chain in (operation.chain, pickle.loads(pickle.dumps(operation.chain))):
                    operation.chain = [link for link in chain if link.ability.ability_id == ability.ability_id]
                    links = {agent.paw: await planning_svc.generate_and_trim_links(agent, operation, [ability]) for agent in agents}
                    assert {paw: [fact.value for link in found for fact in link.used if fact.trait == backup_trait] for paw, found in links.items()} == \
                        {'first': [], 'second': ['second']}, ability.ability_id
                checked += 1
    assert checked >= 6, checked


@pytest.fixture
async def saved(services):
    """A server that goes on with an operation of an earlier version: what the restores and the clean-up of the hosts file were then."""
    abilities = await services['data_svc'].locate('abilities')
    present = {ability.ability_id: copy.deepcopy(ability) for ability in abilities}
    for ability in abilities:
        for executor in ability.executors:
            if set(_traits(executor.command)) & set(BACKUP_TRAITS):
                executor.command = 'old ' + executor.command
                ability.requirements = [requirement for requirement in ability.requirements if requirement.module != reported_by_agent.__name__]
            if ability.ability_id == HOSTS_ABILITY:
                executor.cleanup = ['old ' + executor.cleanup[0]]
    return namedtuple('Saved', 'svc data_svc abilities present')(ResponseService(services), services['data_svc'], abilities, present)


async def test_a_restore_that_waits_from_an_earlier_version_is_made_again(saved):
    """In an operation and for an agent, before the agent gets it or a user agrees. Everything else stays, also in an operation that is over."""
    states, checked = Link('', 'any', MagicMock(ability_id='any'), MagicMock()).states, 0
    links = {}
    for ability in saved.abilities:
        for executor, state, is_collected in itertools.product(ability.executors, ('EXECUTE', 'PAUSE', 'SUCCESS', 'DISCARD'), (False, True)):
            link = Link(command='', paw='first', ability=ability, executor=executor, status=states[state])
            link.collect = link.get_current_timestamp() if is_collected else None
            links[id(link)] = link, bool(set(_traits(executor.command)) & set(BACKUP_TRAITS)) and state in ('EXECUTE', 'PAUSE') and not is_collected
    assert sum(is_taken for _, is_taken in links.values()) >= 12
    for place in ('chain', 'potential_links', 'links', 'over'):
        agent = await saved.data_svc.store(Agent(paw='first', group='blue'))
        operation = Operation(name='any', agents=[agent], adversary=Adversary(), planner=Planner())
        operation.finish = '2020-01-01T00:00:00Z' if place == 'over' else None
        saved.data_svc.ram['operations'] = [operation]
        copies = [copy.copy(link) for link, _ in links.values()]
        setattr(agent if place == 'links' else operation, 'chain' if place == 'over' else place, list(copies))
        before = [link.status for link in copies]
        await saved.svc.renew_saved_commands()
        after = getattr(agent if place == 'links' else operation, 'chain' if place == 'over' else place)
        for link, status, (_, is_taken) in zip(copies, before, links.values()):
            is_taken = is_taken and place != 'over'
            assert link.status == (states['DISCARD'] if is_taken else status), (place, link.ability.ability_id)
            assert any(link is other for other in after) == (not is_taken or place == 'links'), (place, link.ability.ability_id)
            checked += 1
        agent.links = []
    assert checked >= 300, checked


async def test_an_operation_makes_a_restore_again_that_was_taken_out(saved):
    """With the present text. When the old one is only discarded and stays in the operation, the planner takes it for done."""
    planning_svc, checked = PlanningService(), 0
    for ability in saved.abilities:
        for executor, present in zip(ability.executors, saved.present[ability.ability_id].executors):
            for backup_trait in set(_traits(executor.test)) & set(BACKUP_TRAITS):
                path_trait, = set(_traits(executor.test)) - {backup_trait}
                agent = await saved.data_svc.store(Agent(paw='first', group='blue', platform=executor.platform, executors=[executor.name], privilege='Elevated'))
                source = await saved.data_svc.store(Source(name='any', facts=[Fact(path_trait, '/any')]))
                operation = Operation(name='any', agents=[agent], adversary=Adversary(), planner=Planner(), source=source)
                await operation._init_source()
                saved.data_svc.ram['operations'] = [operation]
                report = Link(command='', paw=agent.paw, ability=MagicMock(ability_id='any'), executor=executor, status=0)
                operation.add_link(report)
                await report.create_relationships([Relationship(Fact(path_trait, '/any'), 'has_backup', Fact(backup_trait, 'value')),
                                                   Relationship(Fact(path_trait, '/any'), 'has_property', Fact('has_been_modified', 'True'))], operation)
                old, = await planning_svc.generate_and_trim_links(agent, operation, [ability])
                operation.add_link(old)
                now, state = saved.present[ability.ability_id], old.status
                old.status = old.states['DISCARD']
                assert not await planning_svc.generate_and_trim_links(agent, operation, [now])
                old.status = state
                await saved.svc.renew_saved_commands()
                new, = await planning_svc.generate_and_trim_links(agent, operation, [now])
                assert BaseWorld.decode_bytes(old.command).startswith('old ') and new.executor.command == present.command
                await saved.data_svc.remove('agents', dict(paw=agent.paw))
                checked += 1
    assert checked >= 6, checked


async def test_the_hosts_file_gets_the_present_clean_up(saved):
    """Of a step that has run already, also when the clean-up waits for the agent. One that the agent has got stays."""
    ability, = [ability for ability in saved.abilities if ability.ability_id == HOSTS_ABILITY]
    for executor in ability.executors:
        old = executor.cleanup[0]
        new, = next(other.cleanup for other in saved.present[HOSTS_ABILITY].executors if (other.name, other.platform) == (executor.name, executor.platform))
        chain = [Link(command='', paw='first', ability=ability, executor=copy.copy(executor), status=0),
                 *(Link(command=BaseWorld.encode_string(old), paw='first', ability=ability, executor=copy.copy(executor), cleanup=1) for _ in range(2))]
        chain[2].collect = chain[2].get_current_timestamp()
        operation = Operation(name='any', agents=[], adversary=Adversary(), planner=Planner())
        operation.chain = list(chain)
        saved.data_svc.ram['operations'] = [operation]
        await saved.svc.renew_saved_commands()
        assert operation.chain == chain and chain[0].executor.cleanup == [new]
        assert [BaseWorld.decode_bytes(link.command) for link in chain[1:]] == [_flatten(new), _flatten(old)]


async def test_a_saved_ability_gets_the_requirements_of_this_version(saved):
    """Core keeps those that it has. An ability of somebody else keeps its own."""
    for ability in saved.abilities:
        ability.requirements = []
    other = await saved.data_svc.store(Ability(ability_id='other', name='other', requirements=[]))
    for filename in ABILITY_FILES:
        await saved.data_svc.load_ability_file(filename, BaseWorld.Access.BLUE)
    await saved.svc.renew_requirements()
    found = {ability.ability_id: [requirement.module for requirement in ability.requirements] for ability in await saved.data_svc.locate('abilities')}
    assert found == {**{ability_id: [requirement.module for requirement in ability.requirements] for ability_id, ability in saved.present.items()}, 'other': []}
    assert sum(map(bool, found.values())) >= 14 and other.requirements == []


async def test_the_log_names_an_ability_that_does_not_ask_who_has_seen_the_change(saved, caplog, monkeypatch):
    """A user can store an ability of this plugin in another form. It is theirs, so it stays."""
    read = saved.data_svc.read_ability_file

    async def read_changed(filename, access):
        abilities = await read(filename, access)
        for ability in abilities:
            ability.requirements = []
        return abilities

    await saved.svc.renew_saved_commands()
    assert 'may lose files' not in caplog.text
    monkeypatch.setattr(saved.data_svc, 'read_ability_file', read_changed)
    await saved.svc.renew_saved_commands()
    named = [ability for ability in saved.abilities if any(set(_traits(executor.command)) & set(BACKUP_TRAITS) for executor in ability.executors)]
    assert len(named) >= 2 and all(ability.ability_id in caplog.text for ability in named)
    assert caplog.text.count('may lose files') == len(named)
