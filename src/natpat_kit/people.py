"""Who a request is from. PasswordGate and McpRoute work it out; the app asks
person(request). An app with one user can ignore it."""
from __future__ import annotations

from starlette.requests import HTTPConnection

_KEY = "natpat_kit.person"
# Everyone is "me" in an app with one password or one token.
ME = "me"


def with_person(scope, who: str) -> dict:
    return {**scope, _KEY: who}


def person(request: HTTPConnection) -> str:
    """The person this request (or websocket) is from. In an MCP tool:
    person(ctx.request_context.request)."""
    if _KEY not in request.scope:
        raise RuntimeError("nobody is signed in on this request: it didn't come through "
                           "PasswordGate or McpRoute")
    return request.scope[_KEY]
