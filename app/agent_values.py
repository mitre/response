"""The form of values that an agent reports and that an ability of this plugin puts into a command.

Core makes a value fit for the program that runs the command. Some places in a command take only a number or the ID of a
process, whatever the program is. The traits that stand there have a form here, and a value without this form is left out.
"""
import logging
import re
from functools import wraps

WHOLE_NUMBER = re.compile(r'[0-9]{1,20}')  # one of 64 bits has at most 20 digits
PROCESS_GUID = re.compile(r'[0-9A-Za-z-]{1,128}={0,2}')  # the GUID of Sysmon, or the Base64 text that others write into Elasticsearch
PROCESS_ID_TRAIT = 'host.process.id'
TIME_RANGE_TRAIT = 'sysmon.time.range'
FORMS = {
    PROCESS_ID_TRAIT: WHOLE_NUMBER,
    'host.process.childid': WHOLE_NUMBER,
    'host.pid.unauthorized': WHOLE_NUMBER,
    'host.port.unauthorized': WHOLE_NUMBER,
    'remote.port.unauthorized': WHOLE_NUMBER,
    TIME_RANGE_TRAIT: WHOLE_NUMBER,
    'host.process.guid': PROCESS_GUID,
    'host.process.parentguid': PROCESS_GUID,
    'investigate.process.guid': PROCESS_GUID,
    'investigate.process.parent_guid': PROCESS_GUID,
}


def has_form(trait, value):
    """True if the value has the form of its trait, or if the trait has none. Core leaves out the space around a value."""
    return trait not in FORMS or value is not None and bool(FORMS[trait].fullmatch(str(value).strip()))


def only_with_form(parse):
    """For parse() of a parser: leave out what does not have the form of its trait. The values that the command was given stay."""
    @wraps(parse)
    def parse_with_form(self, blob):
        given = [(fact.trait, fact.value) for fact in self.used_facts]

        def is_taken(fact):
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
