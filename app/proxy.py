"""The preview engine: a reverse proxy that talks to the destination IP.

Request on  http://<id>-<n>.localhost:8000/some/path?x=1
becomes     TCP -> <session ip>:<port>
            TLS SNI  = hosts[n]
            GET /some/path?x=1  with  Host: hosts[n]
The response is streamed back with the few rewrites described in rewrite.py.
"""
import html
import re

from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response, StreamingResponse

from .config import settings
from .rewrite import Rewriter, is_rewritable, rewrite_set_cookie
from .sessions import store
from .upstream import classify_error, host_header, origin_url

LABEL_RE = re.compile(r"^([a-z0-9]{12})-(\d{1,2})$")

ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

# Hop-by-hop headers (RFC 9110) and others we must not forward from the browser.
SKIP_REQUEST_HEADERS = {
    "host", "connection", "keep-alive", "proxy-authorization", "proxy-authenticate",
    "te", "trailer", "transfer-encoding", "upgrade", "content-length",
    "accept-encoding", "forwarded", "x-real-ip", "expect",
}
# Headers we drop from the destination's response.
DROP_RESPONSE_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailer", "transfer-encoding", "upgrade",
    "content-length", "content-encoding",                # re-added below
    "content-security-policy", "content-security-policy-report-only",
    "strict-transport-security",       # would pin HSTS on the preview hostname
    "public-key-pins", "public-key-pins-report-only",
    "alt-svc",                         # advertises HTTP/3 for the REAL host
    "report-to", "nel",
}
REWRITE_HEADERS = {"location", "content-location", "access-control-allow-origin",
                   "refresh", "link"}


class TooLarge(Exception):
    pass


def classify_host(host_header_value: str):
    """Return (session_id, host_index) for preview hosts, 'bad' for unknown
    subdomains, or None for the control UI."""
    host = host_header_value.split(":")[0].lower()
    base = settings.base_domain
    if host == base or not host.endswith("." + base):
        return None
    m = LABEL_RE.match(host[: -(len(base) + 1)])
    return (m.group(1), int(m.group(2))) if m else "bad"


def error_page(status: int, title: str, detail: str = "", hint: str = "",
               back_url: str | None = None) -> HTMLResponse:
    parts = [f"<h1>{html.escape(title)}</h1>"]
    if hint:
        parts.append(f"<p>{html.escape(hint)}</p>")
    if detail:
        parts.append(f"<pre>{html.escape(detail)}</pre>")
    if back_url:
        parts.append(f'<p><a href="{html.escape(back_url)}">Back to DNS Preview</a></p>')
    body = ("<!doctype html><meta charset=utf-8><title>DNS Preview</title>"
            "<style>body{font:16px system-ui;max-width:42rem;margin:4rem auto;padding:0 1rem}"
            "pre{background:#f3f3f3;padding:1rem;overflow:auto;white-space:pre-wrap}</style>"
            + "".join(parts))
    return HTMLResponse(body, status_code=status,
                        headers={"X-Robots-Tag": "noindex", "Cache-Control": "no-store"})


async def _read_limited(upstream, limit: int) -> bytes:
    chunks, total = [], 0
    async for chunk in upstream.aiter_bytes():          # aiter_bytes() = decompressed
        total += len(chunk)
        if total > limit:
            raise TooLarge()
        chunks.append(chunk)
    return b"".join(chunks)


async def handle(request: Request, sid: str, idx: int) -> Response:
    host_hdr = request.headers.get("host", "")
    suffix = host_hdr.split(".", 1)[1]                  # e.g. "localhost:8000"
    pscheme = request.url.scheme                        # how the visitor reached us
    home = f"{pscheme}://{suffix}/"

    session = store.get(sid)
    if session is None or idx >= len(session.hosts):
        return error_page(404, "Preview not found",
                          hint="This preview session has expired or never existed.",
                          back_url=home)

    method = request.method.upper()
    if method not in ALLOWED_METHODS:
        return error_page(405, "Method not allowed")
    if request.headers.get("upgrade"):
        return error_page(501, "WebSockets are not supported in previews yet",
                          hint="The page itself will load, but live/WebSocket features "
                               "will not work.")

    cl = request.headers.get("content-length", "")
    if cl.isdigit() and int(cl) > settings.max_request_bytes:
        return error_page(413, "Request body too large")
    chunks, size = [], 0
    async for c in request.stream():
        size += len(c)
        if size > settings.max_request_bytes:
            return error_page(413, "Request body too large")
        chunks.append(c)
    body = b"".join(chunks)

    store.touch(session)
    host = session.hosts[idx]
    upstream_host_header = host_header(host, session.scheme, session.port)

    # Build the host <-> preview-host mapping for rewriting.
    preview_netlocs = [f"{session.id}-{i}.{suffix}" for i in range(len(session.hosts))]
    real_origins = [f"{session.scheme}://{host_header(h, session.scheme, session.port)}"
                    for h in session.hosts]
    rw = Rewriter(session.hosts, preview_netlocs, pscheme, real_origins)

    # ---- request headers: browser -> destination ----
    fwd = []
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in SKIP_REQUEST_HEADERS or kl.startswith("x-forwarded-"):
            continue
        if kl in ("origin", "referer"):
            v = rw.request_header(v)
        fwd.append((k, v))
    fwd.append(("Host", upstream_host_header))          # <- HTTP layer: original hostname

    # ---- target URL: the IP, same path and query as the visitor asked for ----
    raw_path = request.scope.get("raw_path")
    path = raw_path.decode("latin-1").split("?", 1)[0] if raw_path else request.url.path
    qs = request.scope.get("query_string", b"").decode("latin-1")
    url = origin_url(session.ip, session.scheme, session.port,
                     path + ("?" + qs if qs else ""))

    client = store.client(session, idx)
    try:
        ureq = client.build_request(
            method, url, headers=fwd, content=body or None,
            extensions={"sni_hostname": host})          # <- TLS layer: original hostname
        upstream = await client.send(ureq, stream=True)
    except Exception as e:                              # noqa: BLE001
        d = classify_error(e, host, session.ip, session.port)
        return error_page(504 if d.timeout else 502, d.title, detail=d.detail,
                          hint=d.hint, back_url=home)

    # ---- response headers: destination -> browser ----
    out: list[tuple[str, str]] = []
    for kb, vb in upstream.headers.raw:
        k, v = kb.decode("latin-1"), vb.decode("latin-1")
        kl = k.lower()
        if kl in DROP_RESPONSE_HEADERS:
            continue
        if kl == "set-cookie":
            v = rewrite_set_cookie(v, pscheme == "https")
        elif kl in REWRITE_HEADERS:
            v = rw.rewrite_header(v)
        out.append((k, v))
    out.append(("X-Robots-Tag", "noindex, nofollow"))

    ctype = upstream.headers.get("content-type", "")
    rewrite = (is_rewritable(ctype) and method != "HEAD"
               and upstream.status_code not in (204, 206, 304)
               and "range" not in request.headers)

    if rewrite:
        try:
            data = await _read_limited(upstream, settings.max_rewrite_bytes)
        except TooLarge:
            await upstream.aclose()
            return error_page(502, "Page too large to rewrite",
                              hint=f"Limit is {settings.max_rewrite_bytes} bytes "
                                   "(MAX_REWRITE_BYTES).", back_url=home)
        except Exception as e:                          # noqa: BLE001
            await upstream.aclose()
            d = classify_error(e, host, session.ip, session.port)
            return error_page(502, d.title, detail=d.detail, hint=d.hint, back_url=home)
        await upstream.aclose()
        data = rw.rewrite_body(data, ctype)
        out.append(("Content-Length", str(len(data))))
        resp = Response(content=data, status_code=upstream.status_code)
    else:
        ucl = upstream.headers.get("content-length", "")
        if ucl.isdigit() and int(ucl) > settings.max_response_bytes:
            await upstream.aclose()
            return error_page(502, "Response too large",
                              hint=f"Limit is {settings.max_response_bytes} bytes "
                                   "(MAX_RESPONSE_BYTES).", back_url=home)
        for name in ("content-length", "content-encoding"):   # raw bytes pass through
            val = upstream.headers.get(name)
            if val is not None:
                out.append((name, val))

        async def stream():
            sent = 0
            try:
                async for chunk in upstream.aiter_raw():
                    sent += len(chunk)
                    if sent > settings.max_response_bytes:
                        break
                    yield chunk
            finally:
                await upstream.aclose()

        resp = StreamingResponse(stream(), status_code=upstream.status_code,
                                 background=BackgroundTask(upstream.aclose))

    # Replace Starlette's default headers with exactly ours (keeps duplicate Set-Cookie).
    resp.raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1", "replace"))
                        for k, v in out]
    return resp
