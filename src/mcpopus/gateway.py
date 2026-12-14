"""The dispatcher: one catch-all route that finds the plugin in the registry.

Order of checks for a request to /<plugin>:
  1. Host allow-list (421 otherwise).
  2. Protected resource metadata paths are answered here (RFC 9728).
  3. Plugin name syntax (404 for names that cannot be plugins, e.g. traversal).
  4. PUT /<plugin>/upload/<ticket> is answered here: the one-time link is the permission (uploads.py).
  5. Bearer token bound to this plugin's resource. Missing token, bad token, a token
     for another plugin and an unknown plugin all give the same 401.
  6. Only then is the registry consulted and the request handed to the plugin's app.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from starlette.types import Receive, Scope, Send

from .context import current_client
from .manager import PluginManager
from .oauth import OAuthServer
from .plugin import ToolError
from .routing import Routing, valid_plugin_name
from .stats import clean_header


async def _respond(send: Send, status: int, body: dict, headers: list[tuple[bytes, bytes]] | None = None) -> None:
    payload = json.dumps(body).encode()
    hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode()),
            (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff")]
    await send({"type": "http.response.start", "status": status, "headers": hdrs + (headers or [])})
    await send({"type": "http.response.body", "body": payload})


def _header(scope: Scope, name: bytes) -> str:
    for k, v in scope["headers"]:
        if k == name:
            return v.decode("latin-1")
    return ""


log = logging.getLogger("mcpopus.gateway")

UPLOAD_PREFIX = "/upload/"
MAX_UPLOADS_AT_ONCE = 2  # each body is held in memory
UPLOAD_READ_TIMEOUT = 300.0
UPLOAD_HANDLE_TIMEOUT = 300.0


class _TooLarge(Exception):
    pass


class _Disconnected(Exception):
    pass


async def _read_body(receive: Receive, limit: int) -> bytes:
    data = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise _Disconnected
        data += message.get("body", b"")
        if len(data) > limit:
            raise _TooLarge
        if not message.get("more_body"):
            return bytes(data)


class Gateway:
    def __init__(self, routing: Routing, oauth: OAuthServer, manager: PluginManager, stats: Any = None,
                 trust_proxy: bool = False, record_ip: bool = True) -> None:
        self.routing, self.oauth, self.manager = routing, oauth, manager
        self.stats, self.trust_proxy, self.record_ip = stats, trust_proxy, record_ip
        self._refused: dict[tuple[str | None, str], float] = {}
        self._uploading = 0

    def _note_refusal(self, plugin: str, token: str, resource: str) -> str:
        """Say in the log why a presented token was refused (the caller still gets the one identical 401). An expired token is the
        normal 15 minute cycle and stays at debug level; everything else is what makes a client sign in again, so it is info,
        once per client and reason every five minutes."""
        reason, client = self.oauth.explain_access_failure(token, resource)
        key, now = (client, reason), time.monotonic()
        if now - self._refused.get(key, -1e9) < 300:
            return reason
        self._refused[key] = now
        if len(self._refused) > 500:
            self._refused.clear()
        (log.debug if reason == "expired" else log.info)("access token refused for plugin %s (client %s): %s", plugin, client or "unknown", reason)
        return reason

    def _note_agent(self, scope: Scope, client_id: str, plugin: str) -> None:
        """Record who is calling, from request headers only. Everything here is supplied by the caller (or by the proxy when
        MCPOPUS_TRUST_PROXY_HEADERS is on), so it is for display and never used to decide access."""
        ip = country = ""
        if self.record_ip:
            peer = scope.get("client")
            ip = peer[0] if peer else ""
            if self.trust_proxy:
                ip = (_header(scope, b"cf-connecting-ip") or _header(scope, b"x-forwarded-for").split(",")[0]).strip() or ip
                country = _header(scope, b"cf-ipcountry").strip().upper()
                if not (len(country) == 2 and country.isalpha()):
                    country = ""
        self.stats.seen(client_id, plugin, clean_header(_header(scope, b"user-agent")), clean_header(_header(scope, b"mcp-protocol-version"), 20),
                        clean_header(ip, 64), country)

    async def _upload(self, plugin: str, secret: str, receive: Receive, send: Send) -> None:
        if self._uploading >= MAX_UPLOADS_AT_ONCE:  # before take(): the link stays usable
            await _respond(send, 503, {"error": "busy"}, [(b"retry-after", b"10")])
            return
        ticket = self.manager.uploads.take(plugin, secret)
        loaded = self.manager.get(plugin) if ticket else None
        handler = getattr(loaded.plugin, "receive_upload", None) if loaded else None
        if ticket is None or loaded is None or loaded.generation != ticket.generation or handler is None:
            await _respond(send, 404, {"error": "not_found"})  # the same for unknown, used, expired and stale
            return
        started, status, size = time.perf_counter(), "error", 0
        code, body = 500, {"error": "upload_failed"}
        self._uploading += 1
        loaded.inflight += 1
        token = current_client.set(ticket.client_id)
        try:
            data = await asyncio.wait_for(_read_body(receive, ticket.max_bytes), UPLOAD_READ_TIMEOUT)
            size = len(data)
            result = await asyncio.wait_for(handler(ticket.payload, data), UPLOAD_HANDLE_TIMEOUT)
            code, body, status = 201, {"ok": True, "result": result}, "ok"
        except _TooLarge:
            code, body = 413, {"error": "too_large", "max_bytes": ticket.max_bytes}
        except _Disconnected:
            code, body = 400, {"error": "incomplete"}
        except TimeoutError:
            code, body = 504, {"error": "timeout"}
        except ToolError as e:
            code, body = 409, {"error": str(e)}
        except Exception as e:
            log.exception("plugin %s: receive_upload raised %s", plugin, type(e).__name__)
        finally:
            current_client.reset(token)
            loaded.inflight -= 1
            self._uploading -= 1
            self.manager.audit.record(plugin=plugin, tool="receive_upload", args=[], status=status,
                                      duration_ms=(time.perf_counter() - started) * 1000, size=size, client_id=ticket.client_id)
        await _respond(send, code, body)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return
        host, path = _header(scope, b"host"), scope["path"]
        if not self.routing.host_allowed(host):
            await _respond(send, 421, {"error": "misdirected_request"})
            return

        meta_plugin = self.routing.metadata_plugin(host, path)
        if meta_plugin is not None:
            log.debug("metadata request for %s ua=%r", meta_plugin, _header(scope, b"user-agent")[:100])
            await _respond(send, 200, self.oauth.prm(meta_plugin))
            return

        route = self.routing.resolve(host, path)
        if route is None or not valid_plugin_name(route.plugin):
            await _respond(send, 404, {"error": "not_found"})
            return

        if scope["method"] == "PUT" and route.subpath.startswith(UPLOAD_PREFIX):
            await self._upload(route.plugin, route.subpath[len(UPLOAD_PREFIX):], receive, send)
            return

        resource = self.routing.resource_url(route.plugin)
        principal = None
        auth = _header(scope, b"authorization")
        if auth[:7].lower() == "bearer " and len(auth) < 512:
            principal = self.oauth.verify_access_token(auth[7:].strip(), resource)
        loaded = self.manager.get(route.plugin) if principal else None
        if principal is None:
            # Identical for: no token, bad token, token for another plugin, unknown plugin.
            log.debug("401 %s %r token_presented=%s ua=%r", scope["method"], path[:64], bool(auth), _header(scope, b"user-agent")[:100])
            reason = ""
            if auth[:7].lower() == "bearer " and len(auth) < 512:
                reason = self._note_refusal(route.plugin, auth[7:].strip(), resource)
            hint = 'error="invalid_token", error_description="The access token expired", ' if reason == "expired" else ""  # RFC 6750: a client should refresh, not sign in again
            challenge = f'Bearer {hint}resource_metadata="{self.routing.metadata_url(route.plugin)}"'
            await _respond(send, 401, {"error": "unauthorized"}, [(b"www-authenticate", challenge.encode())])
            return
        if loaded is None:
            await _respond(send, 503, {"error": "plugin_unavailable"}, [(b"retry-after", b"5")])
            return
        if route.subpath != "/":
            await _respond(send, 404, {"error": "not_found"})
            return

        if self.stats is not None:
            self._note_agent(scope, principal.client_id, route.plugin)
        inner: dict[str, Any] = dict(scope, path="/", raw_path=b"/", root_path="")
        token = current_client.set(principal.client_id)
        loaded.inflight += 1
        try:
            await loaded.app(inner, receive, send)
        finally:
            loaded.inflight -= 1
            current_client.reset(token)
