"""A test file of this plugin that cannot run says so: it fails and does not skip itself as a whole.

The test files run in a second pytest, once for each package that the plugin and its tests import, with that
package missing. This file needs nothing but pytest, so that it runs where the others cannot.
"""
import ast
import glob
import json
import os
import subprocess
import sys

import pytest

PLUGIN_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
CALDERA_ROOT = os.path.abspath(os.path.join(PLUGIN_DIR, '..', '..'))
TEST_FILES = sorted(glob.glob(os.path.join(PLUGIN_DIR, 'tests', 'test_*.py')))
# Hides a package once pytest itself has started, and writes down what became of every test file.
OBSERVER = '''
import json
import os
import sys

seen = {}


def pytest_sessionstart(session):
    sys.modules[os.environ['MISSING_PACKAGE']] = None


def note(report):
    seen.setdefault(os.path.basename(report.nodeid.split('::')[0]), set()).add((report.when, report.outcome))


pytest_collectreport = pytest_runtest_logreport = note


def pytest_sessionfinish(session):
    with open(os.environ['SEEN_FILE'], 'w') as f:
        json.dump({name: sorted(map(list, outcomes)) for name, outcomes in seen.items()}, f)
'''


def _imported_packages():
    """Every package outside the standard library that the server code or a test of this plugin imports."""
    packages = set()
    for filename in glob.glob(os.path.join(PLUGIN_DIR, 'app', '**', '*.py'), recursive=True) + glob.glob(os.path.join(PLUGIN_DIR, 'tests', '*.py')):
        with open(filename, encoding='utf-8') as f:
            nodes = list(ast.walk(ast.parse(f.read())))
        names = [alias.name for node in nodes if isinstance(node, ast.Import) for alias in node.names]
        names += [node.module for node in nodes if isinstance(node, ast.ImportFrom) and not node.level]
        packages.update(name.split('.')[0] for name in names)
    return sorted(packages - set(sys.stdlib_module_names) - {'pytest'})


def _run_without(package, tmp_path):
    """Run all test files except this one without a package. Return what became of each file, and the output."""
    (tmp_path / 'response_observer.py').write_text(OBSERVER)
    env = dict(os.environ, MISSING_PACKAGE=package, SEEN_FILE=str(tmp_path / 'seen.json'), PYTHONDONTWRITEBYTECODE='1',
               PYTHONPATH=os.pathsep.join(filter(None, [str(tmp_path), os.environ.get('PYTHONPATH')])))
    others = [os.path.relpath(filename, CALDERA_ROOT) for filename in TEST_FILES if filename != os.path.abspath(__file__)]
    result = subprocess.run([sys.executable, '-m', 'pytest', '-q', '--continue-on-collection-errors', '-p', 'response_observer', '-p', 'no:cacheprovider',
                             '-o', 'asyncio_mode=auto', '--basetemp', str(tmp_path / 'tests'), *others],
                            cwd=CALDERA_ROOT, env=env, capture_output=True, text=True, timeout=600)
    return json.loads((tmp_path / 'seen.json').read_text()), result.stdout


def _outside_functions(node):
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield child
            yield from _outside_functions(child)


def _skips_all_tests(node):
    """True for a skip mark of the whole file, and for a skip while the file is imported."""
    if isinstance(node, ast.Assign):
        return 'pytestmark' in map(ast.unparse, node.targets) and 'skip' in ast.unparse(node.value)
    if isinstance(node, ast.Call):
        name = ast.unparse(node.func)
        return name.split('.')[-1] in ('skip', 'importorskip') and '.mark.' not in name
    return isinstance(node, ast.Raise) and 'SkipTest' in ast.unparse(node)


def test_packages_and_files_are_found():
    assert len(TEST_FILES) >= 5
    assert {'app', 'plugins', 'yaml'} <= set(_imported_packages())


@pytest.mark.parametrize('filename', TEST_FILES, ids=os.path.basename)
def test_no_file_holds_a_skip_for_all_its_tests(filename):
    with open(filename, encoding='utf-8') as f:
        skips = [ast.unparse(node) for node in _outside_functions(ast.parse(f.read())) if _skips_all_tests(node)]
    assert not skips


@pytest.mark.parametrize('package', _imported_packages())
def test_no_file_skips_itself_when_a_package_is_missing(package, tmp_path):
    seen, output = _run_without(package, tmp_path)
    ran = {name for name, outcomes in seen.items() if any(outcome == 'failed' or when == 'call' and outcome == 'passed'
                                                          for when, outcome in outcomes)}
    assert {os.path.basename(filename) for filename in TEST_FILES} - ran == {os.path.basename(__file__)}, output


def test_steps_tests_tell_that_they_need_the_server(tmp_path):
    _, output = _run_without('app', tmp_path)
    assert 'These tests need the Caldera server code' in output
