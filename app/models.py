"""Pydantic models: request validation and API responses."""
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .config import settings
from .security import normalize_hostname, validate_destination_ip


class PreviewRequest(BaseModel):
    domain: str = Field(..., examples=["shop.example.com"])
    ip: str = Field(..., examples=["203.0.113.10"])
    extra_hosts: list[str] = Field(
        default_factory=list, max_length=5,
        description="Other hostnames served by the same new server (e.g. www.example.com) "
                    "so redirects between them stay inside the preview.",
    )
    scheme: Literal["https", "http"] = "https"
    port: int | None = Field(default=None, ge=1, le=65535)
    verify_tls: bool = True

    @field_validator("domain")
    @classmethod
    def _domain(cls, v: str) -> str:
        return normalize_hostname(v)

    @field_validator("extra_hosts")
    @classmethod
    def _extra(cls, v: list[str]) -> list[str]:
        return [normalize_hostname(x) for x in v if x.strip()]

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        return validate_destination_ip(v)

    @model_validator(mode="after")
    def _finish(self):
        if self.port is None:
            self.port = 443 if self.scheme == "https" else 80
        if self.port not in settings.allowed_ports:
            allowed = ", ".join(str(p) for p in sorted(settings.allowed_ports))
            raise ValueError(f"Port {self.port} is not allowed (allowed: {allowed})")
        unique: list[str] = []
        for h in [self.domain, *self.extra_hosts]:
            if h not in unique:
                unique.append(h)
        self.extra_hosts = unique[1:]
        return self


class Step(BaseModel):
    name: str
    status: Literal["ok", "warn", "fail"]
    detail: str = ""
    ms: int | None = None
    info: dict = Field(default_factory=dict)


class HostLink(BaseModel):
    host: str
    url: str


class PreviewResponse(BaseModel):
    ok: bool
    steps: list[Step]
    session_id: str | None = None
    links: list[HostLink] = Field(default_factory=list)
    expires_in: int | None = None
    hosts_file_equivalent: str | None = None
    curl_equivalent: str | None = None
