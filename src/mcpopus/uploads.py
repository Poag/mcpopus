"""One-time upload links: how a client sends a file to a plugin without passing it through a tool call.

A tool asks `ctx.uploads.create(payload, max_bytes)` for a URL. Whoever holds it may PUT one body to it, once, before it expires,
and the plugin's `receive_upload(payload, data)` gets the bytes. No OAuth token is involved: the unguessable URL is the permission,
so it is short lived, single use, and tied to the plugin generation that made it (a reload, unload or policy change drops it).
Tickets live in memory only; a restart drops them.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

HARD_MAX_BYTES = 100_000_000
DEFAULT_TTL = 600
MAX_TTL = 3600
MAX_PENDING = 20  # outstanding links per plugin


class UploadError(Exception):
    """Message is safe to show."""


@dataclass(frozen=True)
class Ticket:
    plugin: str
    generation: int
    payload: Any
    max_bytes: int
    expires: float
    client_id: str | None


class UploadStore:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._tickets: dict[str, Ticket] = {}  # keyed by the SHA-256 of the secret, so a lookup leaks nothing by timing

    @staticmethod
    def _key(secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()

    def _purge(self) -> None:
        now = self._clock()
        for k in [k for k, t in self._tickets.items() if t.expires <= now]:
            del self._tickets[k]

    def issue(self, plugin: str, generation: int, payload: Any, max_bytes: int, ttl: int, client_id: str | None) -> str:
        if not 0 < max_bytes <= HARD_MAX_BYTES:
            raise UploadError(f"max_bytes must be between 1 and {HARD_MAX_BYTES}")
        if not 0 < ttl <= MAX_TTL:
            raise UploadError(f"ttl must be between 1 and {MAX_TTL} seconds")
        self._purge()
        if sum(t.plugin == plugin for t in self._tickets.values()) >= MAX_PENDING:
            raise UploadError("too many unused upload links; use one or wait for them to expire")
        secret = secrets.token_urlsafe(32)
        self._tickets[self._key(secret)] = Ticket(plugin, generation, payload, max_bytes, self._clock() + ttl, client_id)
        return secret

    def take(self, plugin: str, secret: str) -> Ticket | None:
        """Return and forget the ticket, or None if it is unknown, used, expired or for another plugin."""
        self._purge()
        key = self._key(secret)
        ticket = self._tickets.get(key)
        if ticket is None or ticket.plugin != plugin:
            return None
        del self._tickets[key]
        return ticket


class UploadHook:
    """What a plugin sees as ctx.uploads."""

    def __init__(self, store: UploadStore, plugin: str, generation: int, resource_url: str, client: Callable[[], str | None]) -> None:
        self._store, self._plugin, self._generation = store, plugin, generation
        self._base, self._client = resource_url.rstrip("/"), client

    def create(self, payload: Any, max_bytes: int, ttl: int = DEFAULT_TTL) -> str:
        secret = self._store.issue(self._plugin, self._generation, payload, max_bytes, ttl, self._client())
        return f"{self._base}/upload/{secret}"
