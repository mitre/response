from plugins.response.app.requirements.base_requirement import BaseRequirement


class Requirement(BaseRequirement):
    """Lets an ability use a value only on the agent that has reported it. The abilities that put a backup back need this."""

    async def enforce(self, link, operation):
        """
        Given a link and the current operation, check if the agent of the link has itself reported the property of the link's used
        fact. Another agent can have the same path on its own computer.
        :param link
        :param operation
        :return: True if it complies, False if it doesn't
        """
        reports = [relationship for done in operation.chain if done.paw == link.paw for relationship in done.relationships]
        for uf in link.used:
            if self.enforcements['source'] == uf.trait:
                for r in self._get_relationships(uf, reports):
                    if self._check_edge(r.edge) and r.target and r.target.trait == self.enforcements['target']:
                        return True
        return False
