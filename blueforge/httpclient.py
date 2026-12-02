"""Minimal HTTPS client for probing the edge.

It verifies the server certificate against the environment's CA bundle and
sends SNI for the configured hostname while connecting to a fixed address, so
local runs do not depend on /etc/hosts and never disable verification.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .context import RunContext
from .model import CheckPrerequisiteMissing


@dataclass
class Response:
    method: str
    path: str
    status: int
    headers: dict[str, str]
    body: str
    sent_at: float
    elapsed_ms: float
    request_id: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "request_id": self.request_id,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "sent_at_epoch": round(self.sent_at, 3),
            **self.extra,
        }


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, server_name: str, connect_addr: str, port: int, context: ssl.SSLContext, timeout: float):
        super().__init__(server_name, port, context=context, timeout=timeout)
        self._connect_addr = connect_addr
        self._ctx = context

    def connect(self) -> None:
        sock = socket.create_connection((self._connect_addr, self.port), self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


class EdgeClient:
    def __init__(self, ctx: RunContext) -> None:
        edge = ctx.env.get("edge") or {}
        try:
            self.server_name = edge["server_name"]
            self.connect_addr = edge.get("connect_address", edge["server_name"])
            self.port = int(edge.get("https_port", 443))
        except KeyError as e:
            raise CheckPrerequisiteMissing(f"environment edge.{e.args[0]} not configured") from e
        self.ctx = ctx
        self.ssl = ssl.create_default_context()
        ca = edge.get("ca_file")
        if ca:
            path = (ctx.repo_root / ca).resolve()
            if not path.is_file():
                raise CheckPrerequisiteMissing(f"CA file {ca} not found")
            self.ssl = ssl.create_default_context(cafile=str(path))
        self.timeout = float(edge.get("timeout_seconds", 10))

    @property
    def base_url(self) -> str:
        return f"https://{self.server_name}:{self.port}"

    def request(
        self,
        method: str,
        path: str,
        *,
        actor: str | None = None,
        body: Any = None,
        headers: dict[str, str] | None = None,
        user_agent: str = "blueforge-verify/0.1",
    ) -> Response:
        hdrs = {"User-Agent": user_agent, "Accept": "application/json"}
        if actor:
            hdrs["Authorization"] = f"Bearer {self.ctx.token(actor)}"
        payload = None
        if body is not None:
            payload = (
                json.dumps(body).encode()
                if not isinstance(body, (bytes, str))
                else (body.encode() if isinstance(body, str) else body)
            )
            hdrs.setdefault("Content-Type", "application/json")
        hdrs.update(headers or {})
        conn = _PinnedHTTPSConnection(self.server_name, self.connect_addr, self.port, self.ssl, self.timeout)
        sent = time.time()
        t0 = time.perf_counter()
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            text = resp.read(64 * 1024).decode("utf-8", errors="replace")
            headers_out = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
        finally:
            conn.close()
        return Response(
            method=method,
            path=path,
            status=status,
            headers=headers_out,
            body=text,
            sent_at=sent,
            elapsed_ms=(time.perf_counter() - t0) * 1000,
            request_id=headers_out.get("x-request-id", ""),
        )


def ca_path(ctx: RunContext) -> Path | None:
    ca = (ctx.env.get("edge") or {}).get("ca_file")
    return (ctx.repo_root / ca).resolve() if ca else None
