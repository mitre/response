from app.objects.secondclass.c_fact import Fact
from app.objects.secondclass.c_relationship import Relationship
from app.utility.base_parser import BaseParser
from plugins.response.app.agent_values import cut, only_with_form


class Parser(BaseParser):
    """
    Expects info to be given in the following format:
    ** source>target
    where source is the key and target is the value. The target is everything after the first >.
    A text that has white space at an end is left out, see app/agent_values.py.

    Saves the following relationship
    - source: filepath
      edge: <has_hash>  -> this can be named anything
      target: hash
    """

    @only_with_form
    def parse(self, blob):
        """Return a relationship from the text before the first > of each line to the text behind it, for each mapper.

        :param blob: lines of the form source>target
        :return: list of relationships; one with a value that does not have the form of its trait is left out
        :raises ValueError: if a line has no >
        """
        relationships = []
        for match in filter(str.strip, self.line(blob)):
            source, target = match.split('>', 1)
            for mp in self.mappers:
                relationships.append(
                    Relationship(source=Fact(mp.source, cut(mp.source, source)),
                                 edge=mp.edge,
                                 target=Fact(mp.target, cut(mp.target, target)))
                )
        return relationships
