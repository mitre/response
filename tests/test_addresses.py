"""Every address of Caldera that this plugin names is one that Caldera has: in its code, its page, its agent, its commands and its README.

The test finds the addresses in the files of the plugin and looks for each among the routes of core, with the plugin turned on. The web page,
which core sends for each address that it does not know, does not count. A value that the page fills in can be anything. The test does not see
an address that is put together from pieces, nor a client of the page that has another name than `api` or `$api`."""
import re
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

import app
from app.api.rest_api import RestApi
from app.api.v2 import make_app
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
from server import init_swagger_documentation

CALDERA = Path(app.__path__[0]).parent
PLUGIN = Path(__file__).resolve().parents[1]
NAME = hook.__name__.split('.')[1]
PAGES = '.vue', '.js', '.html'
FILLED_IN = re.compile(r'\$\{(?:[^{}]|\{[^{}]*\})*\}|%s')  # a value in an address: `/a/${b}` or '/a/%s'
SAYS_HOW = r"""(?:\bapi\s*\.\s*(\w+)\(\s*|\badd_route\(\s*['"](\w+)['"],\s*)['"`]"""  # $api.get('/a') or add_route('GET', '/a')
ADDRESS = re.compile(r"""(?:%s)?(?<!\.)(/(?:api|file|plugins?)/[^\s'"`<>|;,()\\]*)""" % SAYS_HOW)
ADDRESS_IN_A_PAGE = re.compile(r"""(?:%s|["'`])(/[a-zA-Z][^\s"'`]*)["'`]""" % SAYS_HOW)
# How a page sends a request. Without the whole address in the same place the test cannot read it
CLIENT = re.compile(r"""\bapi\s*(?:\?\.|\[|\(|\.(?!\s*\w+\(\s*(["'`])/[^"'`\n]*\1\s*[,)]))|\b(?:apiV2|axios|EventSource|fetch|restRequest|WebSocket|XMLHttpRequest)\s*[.(]""")
OLD = re.compile(r'/plugin/|/api/(?!v2/|docs\b)|/file/download_exfil\b')  # what has moved to /api/v2, whether something still answers there or not
WAYS = 'GET', 'POST', 'PUT', 'PATCH', 'DELETE'


def _read_files():
    """The text of each file of the plugin that is no program and no test."""
    found = {}
    for path in sorted(path for path in PLUGIN.rglob('*') if path.is_file() and not {'.git', 'tests'} & set(path.relative_to(PLUGIN).parts)):
        try:
            found[path.relative_to(PLUGIN).as_posix()] = path.read_text(encoding='utf-8')
        except UnicodeDecodeError:  # a program
            continue
    return found


def _find_addresses(files):
    """The addresses as (file, how it is asked if the text says so, address), and the requests that this test cannot read as (file, code)."""
    found, unread = set(), []
    for file, text in files.items():
        text, is_page = FILLED_IN.sub('x', text), file.endswith(PAGES)
        for pattern in (ADDRESS, ADDRESS_IN_A_PAGE) if is_page else (ADDRESS,):
            for call, route, address in pattern.findall(text):
                found.add((file, (call or route).upper(), re.split(r'[?#]', address)[0].rstrip('.:')))
        if is_page:
            unread += [(file, text[use.start():].split('\n')[0]) for use in CLIENT.finditer(text)]
    return found, unread


@pytest.fixture
async def has_address(monkeypatch):
    """Whether Caldera with this plugin answers at an address."""
    monkeypatch.setattr(BaseWorld, '_app_configuration', {})
    monkeypatch.setattr(BaseService, '_services', {})
    monkeypatch.chdir(CALDERA)
    for section, file in dict(main='default', agents='agents', payloads='payloads').items():
        BaseWorld.apply_config(section, BaseWorld.strip_yml('conf/%s.yml' % file)[0])
    site, plugin = web.Application(), web.Application()
    app_svc = AppService(site)
    for service in (AuthService, ContactService, DataService, EventService, FileSvc, KnowledgeService, LearningService, PlanningService, RestService):
        service()
    services = app_svc.get_services()
    await RestApi(services).enable()
    app_svc.register_subapp('/api/v2', make_app(services))
    init_swagger_documentation(site)
    await app_svc.run_plugin_hook(hook.enable, plugin)
    await app_svc.plugin_routes.swap(NAME, plugin)

    async def find(way, address):
        found = await site.router.resolve(make_mocked_request(way, address))
        return found.handler if found.http_exception is None else None
    web_page = await find('GET', '/no/such/address')
    assert web_page

    async def has(way, address):
        page = re.fullmatch(r'/plugins/([\w-]+)', address)  # in the browser
        if page:
            return (CALDERA / 'plugins' / page[1] / 'gui' / 'views' / ('%s.vue' % page[1])).is_file()
        return not OLD.match(address) and any([await find(each, address) not in (None, web_page) for each in ([way] if way else WAYS)])
    has.routes = {(route.method, route.resource.canonical) for route in app_svc.plugin_routes if route.method != 'HEAD'}
    return has


async def _find_wrong(files, has_address):
    found, unread = _find_addresses(files)
    return [each for each in sorted(found) if not await has_address(*each[1:])] + unread


async def test_every_address_that_the_plugin_names_is_there(has_address):
    files = _read_files()
    assert await _find_wrong(files, has_address) == []
    found, _ = _find_addresses(files)
    # As many as today. Lower a number only with a reason
    assert len(found) >= 8 and len([file for file, *_ in found if file.endswith(PAGES)]) >= 3


async def test_every_route_of_the_plugin_is_in_its_place(has_address):
    assert len(has_address.routes) >= 4
    assert [route for route in has_address.routes if not route[1].startswith('/api/v2/plugins/%s/' % NAME)] == []


@pytest.mark.parametrize('file, text', [(file, text) for file, texts in {
    'page.vue': (
        "this.$api.get('/plugin/a/b')", '$api.post("/api/rest", {})', "$api.get('/api/agents')", '$api.get(`/file/download_exfil?file=${name}`)',
        "$api.get('/api/v2/plugins/%s/unknown')" % NAME, "$api.get('/api/v2/plugins/unknown/a')", '$api.get("/api/v2/unknown")', "$api.delete('/api/v2/health')",
        "$api.get('/%s/a.js')" % NAME, 'img(src="/%s/a.png")' % NAME, "$api.get(address)", "$api.get('/api/v2/' + name)", '$api\n  .get(address)',
        "$api['get']('/api/v2/health')", "$api({ url: '/api/v2/health' })", "$api?.get('/api/v2/health')", "fetch(address)", "axios.get('/api/v2/health')",
        "new WebSocket(address)", "restRequest('POST', {}, done)"),
    'code.py': ("add_route('GET', '/plugin/a/b', c)", "add_route('GET', '/api/v2/plugins/unknown/b', c)"),
    'code.go': ('fmt.Sprintf("%s/file/unknown", server)',),
    'data.yml': ('curl -d @a $server/api/rest', '$url="#{app.contact.http}/file/unknown";'),
    'README.md': ('Send it to `POST /plugin/a/b`.', 'curl http://localhost:8888/api/rest', 'See http://localhost:8888/plugins/unknown.'),
}.items() for text in texts])
async def test_a_wrong_address_is_found(has_address, file, text):
    assert len(await _find_wrong({file: text}, has_address)) >= 1


@pytest.mark.parametrize('file, text', [(file, text) for file, texts in {
    'page.vue': (
        "$api.get('/api/v2/abilities')", '$api\n  .patch(\n  `/api/v2/abilities/${encodeURIComponent(a.b)}?c=${d}`, e)', 'const $api = inject("$api");', 'run(this.$api);',
        "import a from '@/../../b/static/js/a.js'", "$api.get('/api/v2/plugins/%s')" % NAME),
    'code.py': ("open('plugins/a/conf/b.yml')",),
    'README.md': ('Open http://localhost:8888/plugins/%s. The API is at http://localhost:8888/api/docs.' % NAME, 'cd ../plugins/a'),
}.items() for text in texts])
async def test_a_right_address_is_not_told(has_address, file, text):
    assert await _find_wrong({file: text}, has_address) == []
