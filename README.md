# DNS Preview

Preview a website on a **new server IP** before switching DNS - like editing `/etc/hosts`,
but as a web tool (same idea as SkipDNS).

```
dns-preview/
├── Dockerfile            builds the image (python + all dependencies + the app)
├── .dockerignore
├── requirements.txt      Python dependencies
├── README.md
└── app/
    ├── main.py           FastAPI app: API routes + Host-header router
    ├── config.py         settings (environment variables)
    ├── models.py         Pydantic request/response models + validation
    ├── security.py       hostname/IP validation, SSRF blocklist, rate limiter
    ├── sessions.py       in-memory preview sessions (TTL, per-host HTTP clients)
    ├── diagnostics.py    pre-flight checks: TCP -> TLS (SNI) -> HTTP (Host)
    ├── upstream.py       HTTPX client, URL/Host helpers, error classification
    ├── proxy.py          the preview engine (reverse proxy to the destination IP)
    ├── rewrite.py        URL / header / cookie rewriting
    └── static/           index.html, style.css, app.js (the UI)
```

## Run with Docker (recommended)

```bash
# 1. Build. The LAST argument is the folder containing the Dockerfile,
#    requirements.txt and app/ - so the project can live anywhere.
docker build -t dns-preview .                    # from inside the folder
docker build -t dns-preview /path/to/dns-preview # or from anywhere

# 2. Run
docker run -d --name dns-preview --restart unless-stopped -p 8000:8000 dns-preview

# 3. Open (use "localhost", NOT 127.0.0.1 - previews use subdomains)
http://localhost:8000
```

Useful: `docker logs -f dns-preview`, `docker stop dns-preview`, `docker rm -f dns-preview`.

## Run without Docker (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
(Linux/macOS: `source .venv/bin/activate`.)

## How it works

1. You enter `shop.example.com` + `203.0.113.10`.
2. The backend checks: TCP connect -> TLS handshake with SNI -> `GET /` with the Host header.
3. It creates a session and gives you `http://<id>-0.localhost:8000/`.
4. Every request to that address is proxied to `203.0.113.10` with
   **TLS SNI = shop.example.com** and **Host: shop.example.com**.
   Paths are identical, so CSS/JS/images/forms/logins work.
5. Redirects are NOT followed by the server. The `Location` header is rewritten and the
   browser follows it back through the preview. Each extra hostname gets its own preview host.

Why subdomains instead of `/preview/<id>/path`? With paths, every absolute link such as
`/css/app.css` would break. With subdomains the site sees the same paths it always does.

## Test it

1. Pick any public site, find an IP: `nslookup example.com`.
2. Preview `example.com` with that IP. Compare with:
   `curl -v --resolve example.com:443:<IP> https://example.com/`
3. Try a wrong domain/IP pair to see the TLS diagnostics (certificate mismatch).

### Local lab with a private server (needs lab mode)
```bash
docker run -d --name lab nginx
docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" lab   # e.g. 172.17.0.2
docker rm -f dns-preview
docker run -d --name dns-preview -p 8000:8000 -e ALLOW_PRIVATE_IPS=true dns-preview
```
Preview domain `test.example.com`, that IP, scheme `http`, port `80`.

## Settings (environment variables, `docker run -e NAME=value`)

| Variable | Default | Meaning |
|---|---|---|
| `BASE_DOMAIN` | `localhost` | Host the UI is served on; previews are its subdomains |
| `ALLOW_PRIVATE_IPS` | `false` | Lab mode: allow private/loopback IPs. **Never on a public server** |
| `ACCESS_TOKEN` | empty | If set, creating previews requires this token |
| `SESSION_IDLE_TTL` | `3600` | Seconds without traffic before a preview expires |
| `SESSION_MAX_TTL` | `28800` | Hard session lifetime |
| `MAX_SESSIONS` | `200` | Concurrent previews |
| `CREATE_RATE_PER_MIN` | `20` | Preview creations per client IP per minute |
| `CONNECT_TIMEOUT` / `READ_TIMEOUT` | `6` / `30` | Seconds |
| `MAX_REWRITE_BYTES` | 8 MB | Largest HTML/CSS/JS body that is rewritten |
| `MAX_RESPONSE_BYTES` | 150 MB | Largest streamed response |
| `MAX_REQUEST_BYTES` | 25 MB | Largest upload |

Allowed destination ports: 80, 443, 8080, 8443. Allowed methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS.

## Security model

* The server only connects to the IP you typed; the domain is never resolved via DNS, so
  DNS rebinding cannot redirect it. Redirect targets are never fetched by the server.
* Blocked destinations: private, loopback, link-local, multicast, reserved, shared (100.64/10),
  unspecified, cloud-metadata (169.254.169.254, fd00:ec2::254, ...), IPv4-mapped / NAT64 / 6to4 / Teredo tricks.
* Timeouts, body-size limits, rate limiting, session cap, no client-side cookie jar in the
  server's HTTP client, `X-Forwarded-*` stripped, environment proxies ignored.
* For a public deployment also set `ACCESS_TOKEN`, put it behind TLS (nginx/ALB), and use a
  wildcard DNS record + wildcard certificate for `*.<BASE_DOMAIN>`.

## Known limitations (MVP)

* WebSockets / HTTP upgrade are not proxied.
* CSP and HSTS headers from the destination are removed; SRI `integrity` attributes are stripped.
* JavaScript that builds its own hostname at runtime (`location.hostname` checks, string
  concatenation) cannot be rewritten.
* `__Host-` / `__Secure-` cookie prefixes need an HTTPS preview.
* Cookies set with `Domain=.example.com` are scoped to one preview host, not shared between hosts.
* Third-party hostnames (CDNs, analytics) are left alone and load from the real internet.
* If a site forces http -> https and you chose scheme `http`, you'll get a redirect loop: use `https`.
