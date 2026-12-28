import re

from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser
from plugins.response.app.agent_values import only_with_form


class Parser(BaseParser):
    """Finds the IDs and GUIDs of a process and its parent, in the events of Sysmon as text. The last part of a target trait says which of them."""

    @only_with_form
    def parse(self, blob):
        """Return a relationship from the value that the command was given to each value in the output. The values found are added to used_facts too.

        :param blob: events of Sysmon, with lines such as ProcessGuid: {...}
        :return: list of relationships; one with a value that does not have the form of its trait is left out
        :raises KeyError: if a target trait ends in anything but id, guid, parentid or parentguid
        """
        relationships = []
        all_facts = self.used_facts
        for mp in self.mappers:
            matches = self.parse_options[mp.target.split('.').pop()](blob)
            if not matches:
                continue
            src_fact_value = [f.value for f in all_facts if f.trait == mp.source].pop()
            for match in matches:
                r = Relationship(source=Fact(mp.source, src_fact_value),
                                 edge=mp.edge,
                                 target=Fact(mp.target, match))
                relationships.append(r)
                all_facts.append(r.target)
        return relationships

    @property
    def parse_options(self):
        return dict(
            id=self.parse_id,
            guid=self.parse_guid,
            parentid=self.parse_parentid,
            parentguid=self.parse_parentguid
        )

    @staticmethod
    def parse_id(blob):
        return re.findall(r'\bProcessId: (.*)', blob, re.IGNORECASE)

    @staticmethod
    def parse_guid(blob):
        return re.findall(r'\bProcessGuid:\W+{(.*)}', blob, re.IGNORECASE)

    @staticmethod
    def parse_parentid(blob):
        return re.findall(r'\bParentProcessId: (.*)', blob, re.IGNORECASE)

    @staticmethod
    def parse_parentguid(blob):
        return re.findall(r'\bParentProcessGuid:\W+{(.*)}', blob, re.IGNORECASE)
