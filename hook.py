from app.utility.base_world import BaseWorld
from plugins.response.app.response_svc import ResponseService

name = 'Response'
description = 'An automated incident response plugin'
address = '/plugin/responder/gui'
access = BaseWorld.Access.BLUE
# What Caldera can do with this plugin while the server runs
# No reload: the saved state of the server can hold process trees, which are objects of this plugin's code
live = ('on', 'off')

ELASTICAT_ABILITY = '1837b43e-4fff-46b2-a604-a602f7540469'


async def enable(services):
    BaseWorld.apply_config('response', BaseWorld.strip_yml('plugins/response/conf/response.yml')[0])
    response_svc = ResponseService(services)
    await services.get('data_svc').apply('processtrees')
    app = services.get('app_svc').application
    app.router.add_route('GET', '/plugin/responder/gui', response_svc.splash)
    app.router.add_route('POST', '/plugin/responder/update', response_svc.update_responder)
    app.router.add_route('GET', '/plugin/responder/adversaries', response_svc.response_adversaries)
    app.router.add_route('GET', '/plugin/responder/abilities', response_svc.response_abilities)

    _register_agent(ELASTICAT_ABILITY)

    if BaseWorld.get_config('auto_operation_enable', 'response'):
        await response_svc.register_handler(services.get('event_svc'))


async def expansion(services):
    response_svc = services.get('response_svc')
    await response_svc.apply_adversary_config()


async def destroy(services):
    _unregister_agent(ELASTICAT_ABILITY)


def _register_agent(ability_id):
    """
    Registers an agent with caldera -- the agent's launch commands and variations
     will be displayed in the 'Deploy Agent' modal of the web interface.
    """
    BaseWorld.set_config(name='agents', prop='deployments', value=list({*_get_deployments(), ability_id}))


def _unregister_agent(ability_id):
    """
    Takes an agent out of the 'Deploy Agent' modal again. Does nothing when it is not there.
    """
    BaseWorld.set_config(name='agents', prop='deployments', value=[agent for agent in _get_deployments() if agent != ability_id])


def _get_deployments():
    """The abilities that the 'Deploy Agent' modal offers. The setting has no value when nobody has given it one."""
    return BaseWorld.get_config(name='agents', prop='deployments') or []
