"""In-memory preview sessions.

A session says: "requests arriving on <id>-<n>.<base domain> should be sent to
<ip>, pretending to be hosts[n]". Hosts are numbered so that several hostnames
(shop.example.com, www.example.com ...) can live in one session.
"""
import asyncio
import secrets
import string
import time
from dataclasses import dataclass, field

import httpx

from .config import settings
from .upstream import make_client

_ALPHABET = string.ascii_lowercase + string.digits


class SessionLimitReached(Exception):
    pass


@dataclass
class Session:
    id: str
    hosts: list[str]
    ip: str
    scheme: str
    port: int
    verify_tls: bool
    created: float
    expires: float
    # One HTTP client per hostname: a connection pool must never be shared between
    # hostnames because each one needs its own TLS SNI / certificate.
    clients: dict[int, httpx.AsyncClient] = field(default_factory=dict)


class SessionStore:
    def __init__(self):
        self._sessions: dict[str, Session] = {}

    def create(self, hosts: list[str], ip: str, scheme: str, port: int,
               verify_tls: bool) -> Session:
        if len(self._sessions) >= settings.max_sessions:
            raise SessionLimitReached()
        sid = "".join(secrets.choice(_ALPHABET) for _ in range(12))
        now = time.time()
        s = Session(sid, hosts, ip, scheme, port, verify_tls, now,
                    now + settings.session_idle_ttl)
        self._sessions[sid] = s
        return s

    def get(self, sid: str) -> Session | None:
        s = self._sessions.get(sid)
        if s and s.expires < time.time():
            return None
        return s

    def touch(self, s: Session) -> None:
        now = time.time()
        s.expires = min(now + settings.session_idle_ttl,
                        s.created + settings.session_max_ttl)

    def client(self, s: Session, idx: int) -> httpx.AsyncClient:
        c = s.clients.get(idx)
        if c is None:
            c = s.clients[idx] = make_client(s.verify_tls)
        return c

    async def delete(self, sid: str) -> bool:
        s = self._sessions.pop(sid, None)
        if not s:
            return False
        await self._close(s)
        return True

    async def _close(self, s: Session) -> None:
        for c in s.clients.values():
            try:
                await c.aclose()
            except Exception:
                pass
        s.clients.clear()

    async def sweep(self) -> None:
        now = time.time()
        for sid in [k for k, v in self._sessions.items() if v.expires < now]:
            await self.delete(sid)

    async def sweeper(self) -> None:
        while True:
            await asyncio.sleep(60)
            await self.sweep()

    async def close_all(self) -> None:
        for sid in list(self._sessions):
            await self.delete(sid)


store = SessionStore()
