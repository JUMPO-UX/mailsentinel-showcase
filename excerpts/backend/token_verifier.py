# Excerpt from the private MailSentinel repository, shown for evaluation only.
# Not runnable on its own: imports private modules. All rights reserved.

"""RS256-only Cognito access token verifier with pinned JWKS and strict claim checks."""

import time
from typing import Any, Protocol

import jwt
from app.core.errors import InvalidToken
from app.core.ids import require_id, require_jti
from app.security.principal import VerifiedToken

_MAX_TTL_SECONDS = 24 * 60 * 60
_BANNED_HEADERS = ("jwk", "jku", "x5u", "x5c", "crit")


def _header(token: str) -> dict:
    if (
        not isinstance(token, str)
        or len(token) < 20
        or len(token) > 8192
        or token.count(".") != 2
    ):
        raise InvalidToken()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise InvalidToken() from exc
    if not isinstance(header, dict) or header.get("alg") != "RS256":
        raise InvalidToken()
    for banned in _BANNED_HEADERS:
        if banned in header:
            raise InvalidToken()
    return header


def _decode(token: str, key: Any, issuer: str) -> dict:
    try:
        payload = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=issuer,
            options={
                "require": ["exp", "iat", "iss", "sub", "token_use", "jti"],
                "verify_aud": False,
            },
            leeway=0,
        )
    except jwt.PyJWTError as exc:
        raise InvalidToken() from exc
    if not isinstance(payload, dict):
        raise InvalidToken()
    exp = payload.get("exp")
    iat = payload.get("iat")
    if isinstance(exp, bool) or isinstance(iat, bool):
        raise InvalidToken()
    if not isinstance(exp, int) or not isinstance(iat, int):
        raise InvalidToken()
    if exp - iat > _MAX_TTL_SECONDS or exp - iat <= 0:
        raise InvalidToken()
    if iat > int(time.time()) + 60:
        raise InvalidToken()
    return payload


def _verified_claims(payload: dict, issuer: str, client_id: str) -> VerifiedToken:
    if (
        payload.get("iss") != issuer
        or payload.get("token_use") != "access"
        or payload.get("client_id") != client_id
    ):
        raise InvalidToken()
    try:
        subject = require_id(payload.get("sub"))
        tenant_id = require_id(payload.get("tenant_id"))
        jti = require_jti(payload.get("jti"))
    except ValueError as exc:
        raise InvalidToken() from exc
    return VerifiedToken(
        subject=subject,
        tenant_id=tenant_id,
        jti=jti,
        token_use="access",
    )


class KeySet(Protocol):
    def get_public_key(self, kid: str) -> Any: ...


class CognitoTokenVerifier:
    """Verifies Cognito access tokens against a configured issuer's JWKS.

    The JWKS URL is derived solely from the configured issuer. Token header fields
    cannot select a different key URL, and only RS256 access tokens are accepted.
    """

    def __init__(self, issuer: str, client_id: str, keys: KeySet) -> None:
        if not issuer.startswith("https://") or not client_id:
            raise ValueError("Cognito issuer and client id are required")
        self.issuer = issuer
        self.client_id = client_id
        self._keys = keys

    def verify(self, token: str) -> VerifiedToken:
        header = _header(token)
        kid = header.get("kid")
        if (
            not isinstance(kid, str)
            or not kid
            or len(kid) > 256
            or any(ch in kid for ch in " /?#")
        ):
            raise InvalidToken()
        try:
            public_key = self._keys.get_public_key(kid)
        except InvalidToken:
            raise
        except Exception as exc:
            raise InvalidToken() from exc
        payload = _decode(token, public_key, self.issuer)
        return _verified_claims(payload, self.issuer, self.client_id)
