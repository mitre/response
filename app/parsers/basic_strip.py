from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser
from plugins.response.app.agent_values import cut, only_with_form


class Parser(BaseParser):
    """Takes every line of the output as one value, such as the path of a file."""

    @only_with_form
    def parse(self, blob):
        """Return a relationship for each line that is not empty and each mapper. If the command used a fact of a trait, that value takes the place of the line.

        :param blob: output of the command
        :return: list of relationships; one with a value that does not have the form of its trait is left out
        """
        relationships = []
        for match in filter(str.strip, self.line(blob)):
            for mp in self.mappers:
                source = self.set_value(mp.source, cut(mp.source, match), self.used_facts)
                target = self.set_value(mp.target, cut(mp.target, match), self.used_facts)
                relationships.append(
                    Relationship(source=Fact(mp.source, source),
                                 edge=mp.edge,
                                 target=Fact(mp.target, target))
                )
        return relationships
