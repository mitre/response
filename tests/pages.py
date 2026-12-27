"""The page of the plugin without a browser: node runs its script and asks the server of a test."""
import asyncio
import json
import shutil

import pytest

from plugins.response.tests.core import PLUGIN

PAGE = PLUGIN / 'gui' / 'views' / 'response.vue'

# Stands in for the browser. The steps of a test have the opened page, and what is `known` of it from outside.
RUN = r"""
const { file, address, key, steps } = JSON.parse(process.argv[1]);
const script = require('fs').readFileSync(file, 'utf8').match(/<script setup>([\s\S]*?)<\/script>/)[1].replace(/^import .*$/gm, '');
const known = { shown: [], asked: [], headers: { KEY: key, 'Content-Type': 'application/json' } }, opened = [];
console.error = () => {};
let waiting = 0;
const settle = async () => { do await new Promise((done) => setTimeout(done)); while (waiting); };
const ask = (method) => async (path, body) => {
  known.asked.push([method, path]);
  waiting += 1;
  try {
    const response = await fetch(address + path, { method, headers: known.headers, body: JSON.stringify(body) });
    if (!response.ok) throw new Error(`${response.status} for ${path}`);
    return { data: await response.json() };
  } finally { waiting -= 1; }
};
const given = {
  inject: () => ({ get: ask('GET'), post: ask('POST') }), ref: (value) => ({ value }), onMounted: (run) => opened.push(run),
  toast: ({ message, type }) => known.shown.push([message, type]),
};
const names = [...script.matchAll(/^const (\w+) =/gm)].map(([, name]) => name);
const page = new Function(...Object.keys(given), `${script}; return { ${names} };`)(...Object.values(given));
const open = () => { opened.forEach((run) => run()); return settle(); };
const functions = Object.keys(page).filter((name) => typeof page[name] === 'function');
new (async () => {}).constructor('page', 'known', 'functions', 'open', steps)(page, known, functions, open)
  .then((result) => console.log(JSON.stringify(result)));
"""

needs_node = pytest.mark.skipif(not shutil.which('node'), reason='needs node')


async def on_page(client, key, steps):
    """What the steps return, for a user with this key."""
    given = json.dumps(dict(file=str(PAGE), address=str(client.make_url('')).rstrip('/'), key=key, steps=steps))
    process = await asyncio.create_subprocess_exec('node', '-e', RUN, given, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    output, errors = await asyncio.wait_for(process.communicate(), timeout=60)
    assert errors == b'', errors.decode()
    return json.loads(output)
