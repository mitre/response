from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser
from plugins.response.app.agent_values import cut, only_with_form


class Parser(BaseParser):

    @only_with_form
    def parse(self, blob):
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
