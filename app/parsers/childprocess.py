import re

from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser
from plugins.response.app.agent_values import only_with_form


class Parser(BaseParser):
    """Finds the processes that a process has started, in the events of Sysmon as text. The command has to have used a fact of the source trait."""

    @only_with_form
    def parse(self, blob):
        """Return a relationship from the process that the command was given to each process ID in the output. The IDs found are added to used_facts too.

        :param blob: events of Sysmon, with lines such as ProcessId: 123
        :return: list of relationships; one with a value that does not have the form of its trait is left out
        """
        relationships = []
        all_facts = self.used_facts
        for mp in self.mappers:
            matches = self.parse_childid(blob)
            for match in matches:
                src_fact_value = [f.value for f in all_facts if f.trait == mp.source].pop()
                r = Relationship(source=Fact(mp.source, src_fact_value),
                                 edge=mp.edge,
                                 target=Fact(mp.target, match.strip()))
                relationships.append(r)
                all_facts.append(r.target)
        return relationships

    @staticmethod
    def parse_childid(blob):
        return re.findall(r'\bProcessId: (.*)', blob, re.IGNORECASE)
