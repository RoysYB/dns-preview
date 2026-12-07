"""Everything about talking to the destination server."""
from http.cookiejar import CookiePolicy
from typing import NamedTuple

import httpx

from .config import settings


class NoCookies(CookiePolicy):
    """Refuse to store/send any cookies in the HTTP client.

    Cookies belong to the visitor's browser. If this client kept its own cookie
    jar, one visitor's cookies could leak into another visitor's requests.
    """
    netscape = True
    rfc2965 = False
    rfc2109_as_netscape = None
    hide_cookie2 = False

    def set_ok(self, cookie, request):
        return False

    def return_ok(self, cookie, request):
        return False

    def domain_return_ok(self, domain, request):
        return False

    def path_return_ok(self, path, request):
        return False


def make_client(verify_tls: bool) -> httpx.AsyncClient:
    client = httpx.AsyncClient(
        verify=verify_tls,              # validate the destination's certificate
        follow_redirects=False,         # redirects are handled by the browser, through us
        trust_env=False,                # ignore HTTP(S)_PROXY etc. from the environment
        timeout=httpx.Timeout(settings.read_timeout, connect=settings.connect_timeout),
        limits=httpx.Limits(max_connections=32, max_keepalive_connections=16,
                            keepalive_expiry=30),
    )
    client.cookies.jar.set_policy(NoCookies())
    return client


def origin_url(ip: str, scheme: str, port: int, path_and_query: str = "/") -> str:
    """URL that connects to the IP (TCP) - Host header and SNI are set separately."""
    host = f"[{ip}]" if ":" in ip else ip
    if not path_and_query.startswith("/"):
        path_and_query = "/" + path_and_query
    return f"{scheme}://{host}:{port}{path_and_query}"


def host_header(host: str, scheme: str, port: int) -> str:
    default = 443 if scheme == "https" else 80
    return host if port == default else f"{host}:{port}"


class Diagnosis(NamedTuple):
    stage: str      # tcp | tls | http | internal
    title: str
    hint: str
    detail: str
    timeout: bool


def classify_error(exc: Exception, host: str, ip: str, port: int) -> Diagnosis:
    """Turn a low-level exception into something a human can act on."""
    msg = str(exc) or exc.__class__.__name__
    low = msg.lower()

    if isinstance(exc, httpx.ConnectTimeout):
        return Diagnosis("tcp", "Connection timed out",
                         f"{ip}:{port} did not answer. Check the IP, and that the server's "
                         "firewall / security group allows this port from the internet.",
                         msg, True)
    if isinstance(exc, httpx.ConnectError):
        if "certificate_verify_failed" in low or "hostname mismatch" in low \
                or "certificate" in low:
            return Diagnosis("tls", "Certificate verification failed",
                             f"The server at {ip} did not present a valid certificate for "
                             f"'{host}'. Either the certificate is not installed on the new "
                             "server yet, or it is for a different name. To test anyway, "
                             "start the preview again with 'Verify TLS certificate' turned off.",
                             msg, False)
        if "wrong version number" in low or "http request" in low:
            return Diagnosis("tls", "Port does not speak TLS",
                             f"Port {port} answered with plain HTTP. Use scheme 'http', or "
                             "use the HTTPS port.", msg, False)
        if any(w in low for w in ("ssl", "tls", "handshake", "alert")):
            return Diagnosis("tls", "TLS handshake failed",
                             f"The server rejected the TLS handshake for SNI '{host}'. "
                             "It may have no virtual host / certificate for that name.",
                             msg, False)
        return Diagnosis("tcp", "Could not connect",
                         f"Connection to {ip}:{port} was refused or unreachable. "
                         "Is the web server running and listening on that port?",
                         msg, False)
    if isinstance(exc, httpx.TimeoutException):
        return Diagnosis("http", "Server took too long to respond",
                         "The TCP/TLS connection worked but the web server did not reply "
                         "in time.", msg, True)
    if isinstance(exc, httpx.RemoteProtocolError):
        return Diagnosis("http", "Invalid HTTP response / connection closed",
                         "The server closed the connection or sent something that is not "
                         "valid HTTP. Check the scheme/port combination.", msg, False)
    if isinstance(exc, httpx.HTTPError):
        return Diagnosis("http", "Request failed", "", msg, False)
    return Diagnosis("internal", "Unexpected error", "", msg, False)
