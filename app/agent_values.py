"""The form of values that an agent reports and that an ability of this plugin puts into a command.

Core makes a value fit for the program that runs the command. Some places in a command take only a number or the ID of a
process, whatever the program is. The traits that stand there have a form here, and a value without this form is left out.

Any other text goes into a command like this, and tests/test_response_agent_values.py checks it for every ability:
- sh: name=${0+#{trait}}; and then "$name". The variable holds the text as the agent has reported it. A text can begin with -, so
  that it stands after -- or directly after an option that takes a value, never in one argument with the option. A text can also be
  only -, which is no name for cd and for the programs that compute a hash: cd -P "$name/" and sha256sum < "$name" always mean the
  name. Without -P, cd reads .. after a symbolic link in another way than all other programs. The command changes to a directory
  before it starts tar, because tar can read a backslash in the name after -C.
- PowerShell: "#{trait}" as an argument.

A command for sh prints a text with printf, because some shells read a backslash in what echo prints. In a path that a user gives,
only * has a meaning: it is any text. The ability "Hash Sensitive Files" shows how a command finds what is there. It leaves out a
name with a line break, because a report has one line for each name.

The name of a backup says what it is, because nobody can see that later. tests/test_response_agent_values.py has the list of the ends.
- .whole is a whole copy, .empty one of a file that was really empty. A .part.tar.gz or .part.zip does not hold everything, because the
  agent could not read it all. A name without one of these is from an earlier version, and nobody knows if that backup is whole.
- Only a command that has proved it writes .whole. A directory needs two proofs: the program that packs it has found no error, and it has
  packed as many things as there are. A copy that could not be written, for example on a full disk, is removed and not reported, so that
  the next ones have room. The command does not fail then, because core reads nothing from a command that has failed, also not the
  backups of the other files.

A command that puts a backup back loses nothing, whenever it ends:
- It first makes everything ready in or beside the place that it is for, on the same disk. If something is wrong until then, it changes
  nothing, says why in one line and fails. After that it only renames, and what was there before is removed at the end. A file is written
  over only on Windows, where nothing can be renamed, or where a new file would have another owner or group, cannot be made beside the
  present one, or cannot take its place, for example because the file is mounted. Then the whole backup is beside it, or what was in the
  file is saved first.
- Only a directory whose backup is .whole loses what the backup does not have. With any other backup that stays.
- It works with the backup in a directory of its own, sensitive_files_not_put_back, and brings it back when all is done. The clean-up
  of an operation removes only the directory with the other backups. For sh each user has one, because it is only used by its owner.
- For sh it finds what is in a directory with * and .*, and leaves out . and .. itself. BusyBox does not find a name that is not UTF-8 with
  a set of characters like [!.].
- For sh gzip looks at the checksum of a packed directory first, because the tar of macOS does not.
- A program that fails before the first change says nothing itself, because the one line of the command says why.
- On Windows, what is in a directory is moved with MoveTo of the file or the directory. The destination of Move-Item may be a pattern, and
  then a[1] would replace a1.
- It refuses a path that is a link now, a directory that holds the backup itself, and one with another disk mounted in it.
"""
import logging
import re
from functools import wraps

from plugins.response.app.requirements import source_fact

WHOLE_NUMBER = re.compile(r'[0-9]{1,20}')  # one of 64 bits has at most 20 digits
PROCESS_GUID = re.compile(r'[0-9A-Za-z+/_-]{1,128}={0,2}')  # the GUID of Sysmon, or the Base64 text that others write into Elasticsearch
# A hash, or what a command calls a backup, with the end of a packed file. It has no >, so that a line with a name that has one is left out.
HASH_OR_BACKUP = re.compile(r'[0-9A-Za-z]{1,128}(\.[a-z]+)*')
LINE = re.compile(r'[^\r\n]+')  # core leaves out a line break, and the rest can be something else
# A line without white space at its ends, because core leaves that out too, and without typographic quotes, because PowerShell reads
# them like other quotes. A parser does not know the platform of the agent.
TEXT = re.compile(r'(?!\s)[^\r\n\u201c-\u201e]+(?<!\s)')
PROCESS_ID_TRAIT = 'host.process.id'
BACKUP_TRAITS = ('directory.sensitive.backup', 'file.backup.name')
TIME_RANGE_TRAIT = 'sysmon.time.range'
FORMS = {
    **dict.fromkeys((PROCESS_ID_TRAIT, 'host.process.childid', 'host.pid.unauthorized', 'host.port.unauthorized', 'remote.port.unauthorized',
                     TIME_RANGE_TRAIT), WHOLE_NUMBER),
    **dict.fromkeys(('host.process.guid', 'host.process.parentguid', 'investigate.process.guid', 'investigate.process.parent_guid'), PROCESS_GUID),
    **dict.fromkeys((*BACKUP_TRAITS, 'directory.sensitive.hash', 'file.malicious.hash', 'file.sensitive.hash'), HASH_OR_BACKUP),
    **dict.fromkeys(('directory.sensitive.path', 'file.search.directory', 'file.sensitive.path', 'host.malicious.file', 'host.new.schtask',
                     'remote.suspicious.url'), TEXT),
    **dict.fromkeys(('host.new.cronjob', 'host.user.name'), LINE),
}


def get_traits_from_user(ability):
    """The traits that the requirements of an ability allow only from the fact source. A user may mean more than one thing with
    such a value, for example every file of a kind."""
    return {match['source'] for requirement in ability.requirements if requirement.module == source_fact.__name__ for match in requirement.relationship_match}


def puts_back(command: str) -> bool:
    """True if a command takes a backup that an agent has reported."""
    return any('#{%s}' % trait in command for trait in BACKUP_TRAITS)


def cut(trait: str, value: str) -> str:
    """The value without the white space at its ends. A text stays as it is, so that has_form does not take it for another one."""
    return value if FORMS.get(trait) is TEXT else value.strip()


def has_form(trait, value):
    """True if the value has the form of its trait, or if the trait has none."""
    return trait not in FORMS or value is not None and bool(FORMS[trait].fullmatch(cut(trait, str(value))))


def only_with_form(parse):
    """For parse() of a parser: leave out what does not have the form of its trait. The values that the command was given stay."""
    @wraps(parse)
    def parse_with_form(self, blob):
        """Return what parse finds in the output, without relationships that have a value of a wrong form. The log says which traits. Such values leave used_facts too.

        :param blob: output of the command
        """
        given = [(fact.trait, fact.value) for fact in self.used_facts]

        def is_taken(fact):
            """Tell if a fact is kept: there is none, the command was given it, or its value has the form of its trait."""
            return not fact or (fact.trait, fact.value) in given or has_form(fact.trait, fact.value)

        found = parse(self, blob)
        taken = [relationship for relationship in found if is_taken(relationship.source) and is_taken(relationship.target)]
        if len(taken) < len(found):
            left_out = {fact.trait for relationship in found for fact in (relationship.source, relationship.target) if not is_taken(fact)}
            logging.getLogger('response_parser').warning('%d results of a command left out: no valid value for %s',
                                                         len(found) - len(taken), ', '.join(sorted(left_out)))
        self.used_facts[:] = [fact for fact in self.used_facts if is_taken(fact)]
        return taken
    return parse_with_form
