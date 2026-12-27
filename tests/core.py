"""Caldera's own services and API with this plugin turned on."""
from pathlib import Path
from unittest.mock import MagicMock

from aiohttp import web

import app
from app.api.rest_api import RestApi
from app.api.v2 import make_app, request_size_middleware
from app.api.v2.security import pass_option_middleware
from app.service.app_svc import AppService
from app.service.auth_svc import AuthService
from app.service.contact_svc import ContactService
from app.service.data_svc import DataService
from app.service.event_svc import EventService
from app.service.file_svc import FileSvc
from app.service.knowledge_svc import KnowledgeService
from app.service.learning_svc import LearningService
from app.service.planning_svc import PlanningService
from app.service.rest_svc import RestService
from app.utility.base_service import BaseService
from app.utility.base_world import BaseWorld
from plugins.response import hook

CALDERA = Path(app.__path__[0]).parent
PLUGIN = Path(__file__).resolve().parents[1]
SETTINGS = dict(main='default', agents='agents', payloads='payloads')  # the files in the folder conf of core
SERVICES = (AuthService, ContactService, DataService, EventService, FileSvc, KnowledgeService, LearningService, PlanningService, RestService)


async def build_core(monkeypatch):
    """-> The services by name. The application with all routes is that of `app_svc`."""
    monkeypatch.setattr(BaseWorld, '_app_configuration', {})
    monkeypatch.setattr(BaseService, '_services', {})
    monkeypatch.setattr(FileSvc, '_save', MagicMock())  # keep the session key in memory
    monkeypatch.chdir(CALDERA)
    for name, file in SETTINGS.items():
        BaseWorld.apply_config(name, BaseWorld.strip_yml('conf/%s.yml' % file)[0], apply_hash=(name == 'main'))
    app_svc, plugin = AppService(web.Application(middlewares=[pass_option_middleware, request_size_middleware])), web.Application()
    for service in SERVICES:
        service()
    services = app_svc.get_services()
    await services['auth_svc'].apply(app_svc.application, BaseWorld.get_config('users'))
    await services['auth_svc'].set_login_handlers(services)
    await RestApi(services).enable()
    app_svc.register_subapp('/api/v2', make_app(services))
    await app_svc.run_plugin_hook(hook.enable, plugin)
    await app_svc.plugin_routes.swap(PLUGIN.name, plugin)
    return services
