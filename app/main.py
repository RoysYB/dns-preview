"""DNS Preview - FastAPI application.

Two kinds of requests arrive here, told apart by the HTTP Host header:
  * Host = BASE_DOMAIN            -> the control UI + API   (http://localhost:8000)
  * Host = <id>-<n>.BASE_DOMAIN   -> a previewed website    (proxied to the new server)
"""
import asyncio
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import proxy
from .config import settings
from .diagnostics import run_checks
from .models import HostLink, PreviewRequest, PreviewResponse
from .security import RateLimiter
from .sessions import SessionLimitReached, store

STATIC_DIR = Path(__file__).parent / "static"
limiter = RateLimiter(settings.create_rate_per_min)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(store.sweeper())
    yield
    task.cancel()
    await store.close_all()


app = FastAPI(title="DNS Preview", version="0.2.0", lifespan=lifespan)


@app.middleware("http")
async def preview_router(request: Request, call_next):
    target = proxy.classify_host(request.headers.get("host", ""))
    if target is None:
        return await call_next(request)               # control UI / API
    if target == "bad":
        return PlainTextResponse("Unknown preview host", status_code=404)
    return await proxy.handle(request, *target)       # a previewed website


def _require_token(request: Request) -> None:
    if settings.access_token:
        given = request.headers.get("x-access-token", "")
        if not secrets.compare_digest(given, settings.access_token):
            raise HTTPException(401, "Missing or wrong access token")


def _links(request: Request, session) -> list[HostLink]:
    scheme, host_hdr = request.url.scheme, request.headers["host"]
    return [HostLink(host=h, url=f"{scheme}://{session.id}-{i}.{host_hdr}/")
            for i, h in enumerate(session.hosts)]


@app.get("/api/health")
async def health():
    return {"status": "ok", "app": "dns-preview",
            "token_required": bool(settings.access_token),
            "lab_mode": settings.allow_private_ips,
            "base_domain": settings.base_domain,
            "active_previews": len(store._sessions)}


@app.post("/api/previews", response_model=PreviewResponse)
async def create_preview(req: PreviewRequest, request: Request):
    _require_token(request)
    client_key = request.client.host if request.client else "unknown"
    if not limiter.allow(client_key):
        raise HTTPException(429, "Too many requests - slow down")

    host_name = request.headers.get("host", "").split(":")[0].lower()
    if host_name != settings.base_domain:
        raise HTTPException(
            400, f"Open this app at its base domain ('{settings.base_domain}'), not "
                 f"'{host_name}': previews need subdomains of it.")

    hosts = [req.domain, *req.extra_hosts]
    steps = await run_checks(req.domain, req.ip, req.scheme, req.port,
                             req.verify_tls, hosts)
    if any(s.status == "fail" for s in steps):
        return PreviewResponse(ok=False, steps=steps)

    try:
        session = store.create(hosts, req.ip, req.scheme, req.port, req.verify_tls)
    except SessionLimitReached:
        raise HTTPException(503, "Too many active previews - try again later")

    ip_for_curl = f"[{req.ip}]" if ":" in req.ip else req.ip
    return PreviewResponse(
        ok=True, steps=steps, session_id=session.id, links=_links(request, session),
        expires_in=settings.session_idle_ttl,
        hosts_file_equivalent=f"{req.ip}    {' '.join(hosts)}",
        curl_equivalent=(f"curl -v --resolve {req.domain}:{req.port}:{ip_for_curl} "
                         f"{req.scheme}://{req.domain}/"),
    )


@app.get("/api/previews/{sid}")
async def preview_status(sid: str, request: Request):
    _require_token(request)
    s = store.get(sid)
    if not s:
        raise HTTPException(404, "Preview not found or expired")
    return {"session_id": s.id, "hosts": s.hosts, "ip": s.ip,
            "scheme": s.scheme, "port": s.port,
            "expires_in": max(0, int(s.expires - time.time()))}


@app.delete("/api/previews/{sid}")
async def stop_preview(sid: str, request: Request):
    _require_token(request)
    if not await store.delete(sid):
        raise HTTPException(404, "Preview not found or expired")
    return {"stopped": True}


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
