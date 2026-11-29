# Excerpt from the private MailSentinel repository, shown for evaluation only.
# Not runnable on its own. All rights reserved.

"""Cognito Pre-Token Generation V2_0 Lambda handler.

Copies the immutable Cognito attribute ``custom:tenant_id`` into the access token's
``tenant_id`` claim. Fails closed with a fixed generic error whenever the attribute
is missing or malformed so no access token can ever be issued without a valid tenant.
"""

from __future__ import annotations

import re
from typing import Any

_TENANT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SIGN_IN_ERROR = "Sign-in is not available for this account."


class SignInUnavailableError(Exception):
    """Fixed failure surfaced by Cognito managed login."""


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    try:
        tenant_id = event["request"]["userAttributes"].get("custom:tenant_id")
    except (KeyError, TypeError, AttributeError):
        raise SignInUnavailableError(_SIGN_IN_ERROR) from None

    if not isinstance(tenant_id, str) or _TENANT_ID.fullmatch(tenant_id) is None:
        raise SignInUnavailableError(_SIGN_IN_ERROR)

    event["response"] = {
        "claimsAndScopeOverrideDetails": {
            "accessTokenGeneration": {
                "claimsToAddOrOverride": {
                    "tenant_id": tenant_id,
                }
            }
        }
    }
    return event
