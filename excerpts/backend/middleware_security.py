# Excerpt from the private MailSentinel repository, shown for evaluation only.
# Not runnable on its own: imports private modules. All rights reserved.

"""ASGI security middleware: 9 response headers, body/depth caps, and client tenant_id rejection."""

import json
from urllib.parse import unquote_plus

from starlette.datastructures import MutableHeaders


class SecurityHeadersMiddleware:
    def __init__(self, app, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Content-Security-Policy"] = (
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
                )
                headers["Cross-Origin-Resource-Policy"] = "same-site"
                headers["Permissions-Policy"] = (
                    "geolocation=(), microphone=(), camera=()"
                )
                headers["Cache-Control"] = "no-store"
                headers["X-Permitted-Cross-Domain-Policies"] = "none"
                headers["Server"] = "mailsentinel"
                if self.hsts:
                    headers["Strict-Transport-Security"] = (
                        "max-age=63072000; includeSubDomains"
                    )
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RejectClientTenantMiddleware:
    """A client-supplied tenant_id is rejected. Tenant comes only from the verified token."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        query = scope.get("query_string", b"").decode("latin-1")
        if _has_query_key(query, "tenant_id"):
            await _json(send, 400, "invalid_request", "tenant_id is not accepted")
            return
        path = scope.get("path", "")
        if path.rstrip("/").endswith("/tenants") or "/tenants/" in path:
            await _json(send, 404, "not_found", "Resource not found")
            return
        method = scope.get("method", "GET")
        if method not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        body, replay = await _read_body(receive)
        content_type = _header(scope, b"content-type")
        if content_type.startswith(b"application/json"):
            if not _json_depth_within_limit(body):
                await _json(send, 400, "invalid_request", "JSON nesting is too deep")
                return
            if _json_has_tenant(body):
                await _json(send, 400, "invalid_request", "tenant_id is not accepted")
                return
        await self.app(scope, replay, send)


def _has_query_key(query: str, key: str) -> bool:
    for part in query.split("&"):
        name = part.split("=", 1)[0]
        if unquote_plus(name) == key:
            return True
    return False


def _json_depth_within_limit(body: bytes, max_depth: int = 8) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for value in body:
        if in_string:
            if escaped:
                escaped = False
            elif value == 0x5C:
                escaped = True
            elif value == 0x22:
                in_string = False
            continue
        if value == 0x22:
            in_string = True
        elif value in (0x7B, 0x5B):
            depth += 1
            if depth > max_depth:
                return False
        elif value in (0x7D, 0x5D):
            depth = max(0, depth - 1)
    return True
