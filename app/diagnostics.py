"""Pre-flight checks shown to the user before a preview session is created.

TCP connect -> TLS handshake (with SNI) -> one HTTP request (with Host header).
Each step is timed, so you can SEE the layers you are studying.
"""
import asyncio
import ssl
import time
from urllib.parse import urlsplit

import certifi

from .config import settings
from .models import Step
from .upstream import classify_error, host_header, make_client, origin_url

_TIMEOUTS = (asyncio.TimeoutError, TimeoutError)


def _ms(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


def _cert_summary(cert: dict) -> dict:
    if not cert:
        return {}
    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    return {
        "subject": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "expires": cert.get("notAfter", ""),
        "alt_names": sans[:10],
    }


async def _close(writer) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


async def check_tcp(ip: str, port: int) -> Step:
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port),
                                      settings.connect_timeout)
        await _close(w)
        return Step(name="TCP connect", status="ok", ms=_ms(t0),
                    detail=f"Three-way handshake with {ip}:{port} completed")
    except _TIMEOUTS:
        return Step(name="TCP connect", status="fail", ms=_ms(t0),
                    detail=f"No answer from {ip}:{port} (timeout). Check the IP and the "
                           "server firewall / security group.")
    except OSError as e:
        return Step(name="TCP connect", status="fail", ms=_ms(t0),
                    detail=f"Connection to {ip}:{port} failed: {e.strerror or e}")


async def check_tls(domain: str, ip: str, port: int, verify: bool) -> Step:
    ctx = ssl.create_default_context(cafile=certifi.where())
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    try:
        # server_hostname is what goes into the TLS ClientHello as SNI
        _, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=domain),
            settings.connect_timeout)
        so = w.get_extra_info("ssl_object")
        info = {"sni": domain, "tls_version": so.version(),
                "cipher": (so.cipher() or ("",))[0]}
        info.update(_cert_summary(so.getpeercert()))
        await _close(w)
        if verify:
            detail = f"{info['tls_version']} with SNI '{domain}'; certificate verified"
            return Step(name="TLS handshake", status="ok", ms=_ms(t0), detail=detail,
                        info=info)
        return Step(name="TLS handshake", status="warn", ms=_ms(t0), info=info,
                    detail=f"{info['tls_version']} with SNI '{domain}'; certificate was "
                           "NOT verified (verification is turned off)")
    except ssl.SSLCertVerificationError as e:
        return Step(name="TLS handshake", status="fail", ms=_ms(t0),
                    detail=f"Certificate verification failed: {e.verify_message}. "
                           "If the certificate is not installed on the new server yet, "
                           "turn off 'Verify TLS certificate' to test anyway.")
    except ssl.SSLError as e:
        return Step(name="TLS handshake", status="fail", ms=_ms(t0),
                    detail=f"TLS handshake failed: {e.reason or e}. The server may have no "
                           f"virtual host for SNI '{domain}', or this port is not HTTPS.")
    except _TIMEOUTS:
        return Step(name="TLS handshake", status="fail", ms=_ms(t0),
                    detail="TLS handshake timed out")
    except OSError as e:
        return Step(name="TLS handshake", status="fail", ms=_ms(t0),
                    detail=f"TLS connection failed: {e.strerror or e}")


async def check_http(domain: str, ip: str, scheme: str, port: int, verify: bool,
                     all_hosts: list[str]) -> Step:
    client = make_client(verify)
    t0 = time.perf_counter()
    try:
        req = client.build_request(
            "GET", origin_url(ip, scheme, port, "/"),
            headers={"Host": host_header(domain, scheme, port),
                     "User-Agent": "dns-preview/1.0", "Accept": "*/*"},
            extensions={"sni_hostname": domain})
        resp = await client.send(req, stream=True)
        try:
            status = resp.status_code
            info = {"status": status, "server": resp.headers.get("server", ""),
                    "content_type": resp.headers.get("content-type", "")}
            detail = f"GET / with Host: {domain} -> HTTP {status}"
            level = "ok"
            loc = resp.headers.get("location")
            if loc:
                info["location"] = loc
                detail += f" -> {loc}"
                target = (urlsplit(loc).hostname or "").lower()
                if target and target not in all_hosts:
                    level = "warn"
                    detail += (f". '{target}' is not in your hostname list: the preview "
                               "will leave this server when that redirect is followed. "
                               "Add it under 'Additional hostnames' to keep it inside.")
            elif status >= 500:
                level = "warn"
                detail += " (server error - the site itself may be misconfigured)"
            elif status >= 400:
                level = "warn"
                detail += " (the server answered, but not with a normal page)"
            return Step(name="HTTP request", status=level, detail=detail,
                        ms=_ms(t0), info=info)
        finally:
            await resp.aclose()
    except Exception as e:                      # noqa: BLE001 - we report everything
        d = classify_error(e, domain, ip, port)
        return Step(name="HTTP request", status="fail", ms=_ms(t0),
                    detail=f"{d.title}. {d.hint} ({d.detail})".strip())
    finally:
        await client.aclose()


async def run_checks(domain: str, ip: str, scheme: str, port: int, verify: bool,
                     all_hosts: list[str]) -> list[Step]:
    steps = [await check_tcp(ip, port)]
    if steps[-1].status == "fail":
        return steps
    if scheme == "https":
        steps.append(await check_tls(domain, ip, port, verify))
        if steps[-1].status == "fail":
            return steps
    steps.append(await check_http(domain, ip, scheme, port, verify, all_hosts))
    return steps
