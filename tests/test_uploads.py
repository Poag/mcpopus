"""One-time upload links: the store, and the gateway route over real HTTP."""

from __future__ import annotations

import pytest

from .conftest import make_plugin
from mcpopus.uploads import MAX_PENDING, UploadError, UploadStore

PLUGIN = '''
from mcpopus.plugin import Plugin, ToolError


class P(Plugin):
    received = []

    async def receive_upload(self, payload, data):
        if payload == "refuse":
            raise ToolError("no thanks")
        if payload == "boom":
            raise RuntimeError("secret detail")
        self.received.append((payload, data))
        return {"size": len(data)}


async def setup(host):
    await host.add_plugin(P(host.context))
'''


def test_ticket_is_single_use_bound_to_plugin_and_expires():
    now = [0.0]
    store = UploadStore(clock=lambda: now[0])
    s = store.issue("a", 1, "p", 10, 60, None)
    assert store.take("b", s) is None
    assert store.take("a", s).payload == "p"
    assert store.take("a", s) is None
    s = store.issue("a", 1, "p", 10, 60, None)
    now[0] = 61
    assert store.take("a", s) is None


def test_limits():
    store = UploadStore()
    for bad in ((0, 60), (200_000_000, 60), (10, 0), (10, 7200)):
        with pytest.raises(UploadError):
            store.issue("a", 1, None, *bad, None)
    for _ in range(MAX_PENDING):
        store.issue("a", 1, None, 10, 60, None)
    with pytest.raises(UploadError):
        store.issue("a", 1, None, 10, 60, None)


@pytest.fixture
async def up(running):
    make_plugin(running.plugins_dir, "up", PLUGIN)
    running.host.manager.discover()
    await running.host.manager.load("up")
    return running


def link(running, payload, max_bytes=100):
    url = running.host.manager.get("up").plugin.ctx.uploads.create(payload, max_bytes)
    assert url.startswith(running.base + "/up/upload/")
    return url


async def test_upload_once_without_a_bearer_token(up):
    url = link(up, "x")
    async with up.client() as c:
        r = await c.put(url, content=b"\x00hello")
        assert r.status_code == 201 and r.json() == {"ok": True, "result": {"size": 6}}
        assert up.host.manager.get("up").plugin.received[-1] == ("x", b"\x00hello")
        assert (await c.put(url, content=b"again")).status_code == 404
        assert (await c.put(up.base + "/up/upload/nonsense", content=b"a")).status_code == 404
    assert any(e["tool"] == "receive_upload" and e["status"] == "ok" and e["size"] == 6 for e in up.host.audit.tail())


async def test_failures(up):
    async with up.client() as c:
        url = link(up, "x", max_bytes=4)
        assert (await c.put(url, content=b"12345")).status_code == 413
        r = await c.put(link(up, "refuse"), content=b"a")
        assert r.status_code == 409 and r.json() == {"error": "no thanks"}
        r = await c.put(link(up, "boom"), content=b"a")
        assert r.status_code == 500 and "secret detail" not in r.text
        url = link(up, "x")
        # other methods on the link still need OAuth
        assert (await c.get(url)).status_code == 401
        assert (await c.post(url, content=b"a")).status_code == 401
        await up.host.manager.reload("up")
        assert (await c.put(url, content=b"a")).status_code == 404
