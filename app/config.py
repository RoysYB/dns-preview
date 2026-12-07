"""All tunable settings, read from environment variables.

Set them with `docker run -e NAME=value ...` or in your shell.
"""
import os


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    return int(os.getenv(name, default))


def _float(name: str, default: float) -> float:
    return float(os.getenv(name, default))


class Settings:
    # Domain the control UI is served on. Every preview gets a subdomain of it:
    #   http://localhost:8000            -> the DNS Preview UI
    #   http://<id>-0.localhost:8000     -> a previewed website
    # In production set this to e.g. "preview.yourtool.com" (+ wildcard DNS/cert).
    base_domain: str = os.getenv("BASE_DOMAIN", "localhost").strip().lower()

    # LAB MODE: allow private/loopback destination IPs (never enable on a public server).
    allow_private_ips: bool = _bool("ALLOW_PRIVATE_IPS", False)

    # If set, creating a preview requires header X-Access-Token with this value.
    access_token: str = os.getenv("ACCESS_TOKEN", "")

    # Sessions
    session_idle_ttl: int = _int("SESSION_IDLE_TTL", 3600)       # seconds without traffic
    session_max_ttl: int = _int("SESSION_MAX_TTL", 8 * 3600)     # hard lifetime
    max_sessions: int = _int("MAX_SESSIONS", 200)
    create_rate_per_min: int = _int("CREATE_RATE_PER_MIN", 20)   # per client IP

    # Upstream (destination server) limits
    connect_timeout: float = _float("CONNECT_TIMEOUT", 6.0)
    read_timeout: float = _float("READ_TIMEOUT", 30.0)
    max_rewrite_bytes: int = _int("MAX_REWRITE_BYTES", 8 * 1024 * 1024)
    max_response_bytes: int = _int("MAX_RESPONSE_BYTES", 150 * 1024 * 1024)
    max_request_bytes: int = _int("MAX_REQUEST_BYTES", 25 * 1024 * 1024)

    # Only these destination ports may be contacted.
    allowed_ports: frozenset = frozenset({80, 443, 8080, 8443})


settings = Settings()
