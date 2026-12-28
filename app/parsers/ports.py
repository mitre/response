from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser
from plugins.response.app.agent_values import only_with_form


class Parser(BaseParser):
    """Reads a list of ports and the processes that use them."""

    @only_with_form
    def parse(self, blob):
        """Return a relationship from the process to the port for each entry and each mapper. If the command used a fact of a trait, that value is taken.

        :param blob: JSON list of objects with pid and port
        :return: list of relationships; one with a value that does not have the form of its trait is left out
        """
        relationships = []
        for match in self.load_json(blob):
            for mp in self.mappers:
                source = self.set_value(mp.source, match['pid'], self.used_facts)
                target = self.set_value(mp.target, match['port'], self.used_facts)
                relationships.append(
                    Relationship(source=Fact(mp.source, source),
                                 edge=mp.edge,
                                 target=Fact(mp.target, target))
                )
        return relationships
