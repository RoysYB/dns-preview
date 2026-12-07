"""Rewriting so a site keeps working when it is served from a different hostname.

Because every real hostname gets its own preview hostname and we keep the paths
identical, most pages work untouched. We only need to fix places where the REAL
hostname is written out in full:
  * absolute URLs in HTML / CSS / JS / JSON   (https://shop.example.com/x)
  * protocol-relative URLs                    (//shop.example.com/x)
  * Location / Link / CORS headers
  * Set-Cookie attributes that tie a cookie to the real domain
  * Origin / Referer headers going the other way (browser -> server)
"""
import re

_BOUNDARY = rb"(?![A-Za-z0-9-]|\.[A-Za-z0-9])"
_INTEGRITY = re.compile(rb"""\sintegrity\s*=\s*("[^"]*"|'[^']*')""", re.IGNORECASE)

REWRITE_TYPES = {
    "text/html", "application/xhtml+xml", "text/css", "text/javascript",
    "application/javascript", "application/x-javascript", "application/json",
    "text/xml", "application/xml", "image/svg+xml", "application/manifest+json",
}


def is_rewritable(content_type: str) -> bool:
    ct = content_type.split(";")[0].strip().lower()
    return ct in REWRITE_TYPES or ct.endswith("+json") or ct.endswith("+xml")


class Rewriter:
    def __init__(self, real_hosts: list[str], preview_netlocs: list[str],
                 preview_scheme: str, real_origins: list[str]):
        """
        real_hosts       ['shop.example.com', 'www.example.com']
        preview_netlocs  ['abc-0.localhost:8000', 'abc-1.localhost:8000']
        preview_scheme   'http' | 'https'   (how the visitor reaches the preview)
        real_origins     ['https://shop.example.com', ...]  (what the server expects)
        """
        self.preview_scheme = preview_scheme
        self._to_preview = {h.lower().encode(): n.encode()
                            for h, n in zip(real_hosts, preview_netlocs)}
        self._origin_pairs = [(f"{preview_scheme}://{n}", o)
                              for n, o in zip(preview_netlocs, real_origins)]
        alt = b"|".join(re.escape(h) for h in sorted(self._to_preview, key=len, reverse=True))
        # optional :port after the host is dropped (the preview host has its own port)
        tail = rb")(?::\d{1,5})?" + _BOUNDARY
        self._abs = re.compile(rb"https?:(?P<sl>\\?/\\?/)(?P<host>" + alt + tail, re.IGNORECASE)
        self._rel = re.compile(rb"(?<![:A-Za-z0-9_/\\])(?P<sl>\\?/\\?/)(?P<host>" + alt + tail,
                               re.IGNORECASE)

    # ---- server -> browser -------------------------------------------------
    def rewrite(self, data: bytes) -> bytes:
        scheme = self.preview_scheme.encode()
        data = self._abs.sub(
            lambda m: scheme + b":" + m.group("sl") + self._to_preview[m.group("host").lower()],
            data)
        return self._rel.sub(
            lambda m: m.group("sl") + self._to_preview[m.group("host").lower()], data)

    def rewrite_body(self, data: bytes, content_type: str) -> bytes:
        data = self.rewrite(data)
        if content_type.lower().startswith(("text/html", "application/xhtml")):
            # Subresource-Integrity hashes would no longer match rewritten files.
            data = _INTEGRITY.sub(b"", data)
        return data

    def rewrite_header(self, value: str) -> str:
        return self.rewrite(value.encode("latin-1")).decode("latin-1")

    # ---- browser -> server -------------------------------------------------
    def request_header(self, value: str) -> str:
        for preview_origin, real_origin in self._origin_pairs:
            value = value.replace(preview_origin, real_origin)
        return value


def rewrite_set_cookie(value: str, preview_is_https: bool) -> str:
    """Make a cookie valid for the preview hostname.

    * Domain=... is removed so the cookie binds to the preview host itself.
    * On plain-http previews, Secure is removed and SameSite=None becomes Lax
      (browsers reject Secure / SameSite=None cookies over http).
    """
    parts = [p.strip() for p in value.split(";")]
    out = [parts[0]]
    for p in parts[1:]:
        low = p.lower()
        if low.startswith("domain="):
            continue
        if not preview_is_https:
            if low == "secure":
                continue
            if low == "samesite=none":
                out.append("SameSite=Lax")
                continue
        out.append(p)
    return "; ".join(out)
