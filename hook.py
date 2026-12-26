from app.utility.base_world import BaseWorld
from plugins.response.app.response_svc import ResponseService

name = 'Response'
description = 'An automated incident response plugin'
address = None
access = BaseWorld.Access.BLUE
# What Caldera can do with this plugin while the server runs
# No reload: the saved state of the server can hold process trees, which are objects of this plugin's code
live = ('on', 'off')

ELASTICAT_ABILITY = '1837b43e-4fff-46b2-a604-a602f7540469'


async def enable(services):
    BaseWorld.apply_config('response', BaseWorld.strip_yml('plugins/response/conf/response.yml')[0])
    response_svc = ResponseService(services)
    await services.get('data_svc').apply('processtrees')
    await response_svc.renew_saved_commands()
    app = services.get('app_svc').application
    app.router.add_route('POST', '/api/v2/plugins/response/update', response_svc.update_responder)
    app.router.add_route('GET', '/api/v2/plugins/response/adversaries', response_svc.response_adversaries)
    app.router.add_route('GET', '/api/v2/plugins/response/abilities', response_svc.response_abilities)
    app.router.add_route('GET', '/api/v2/plugins/response/processtrees', response_svc.response_processtrees)

    _register_agent(ELASTICAT_ABILITY)

    if BaseWorld.get_config('auto_operation_enable', 'response'):
        await response_svc.register_handler(services.get('event_svc'))


async def expansion(services):
    response_svc = services.get('response_svc')
    await response_svc.apply_adversary_config()
    await response_svc.renew_requirements()


async def destroy(services):
    _unregister_agent(ELASTICAT_ABILITY)


def _register_agent(ability_id):
    """
    Registers an agent with caldera -- the agent's launch commands and variations
     will be displayed in the 'Deploy Agent' modal of the web interface.
    """
    agents = set(BaseWorld.get_config(name='agents', prop='deployments') or [])
    agents.add(ability_id)
    BaseWorld.set_config(name='agents', prop='deployments', value=list(agents))


def _unregister_agent(ability_id):
    """
    Takes an agent out of the 'Deploy Agent' modal again. Does nothing when it is not there.
    """
    agents = [agent for agent in BaseWorld.get_config(name='agents', prop='deployments') or [] if agent != ability_id]
    BaseWorld.set_config(name='agents', prop='deployments', value=agents)
