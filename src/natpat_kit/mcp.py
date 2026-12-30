"""Lets chat apps reach an app's MCP server, behind a token."""
from __future__ import annotations

import hmac
import logging
from typing import Protocol

from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse

from natpat_kit.people import ME, with_person
from natpat_kit.secrets import require_secrets, secret

PATH = "/mcp"

logger = logging.getLogger("natpat_kit")


class Tokens(Protocol):
    """How McpRoute checks a token. Write your own to look them up somewhere."""

    def who(self, token: str) -> str | None:
        """The person this token belongs to, or None."""


class OneToken:
    """One token, in an environment variable. Refuses to start on the server
    without it; anywhere else, no token means nobody gets in."""

    def __init__(self, env: str) -> None:
        self.env = env
        require_secrets(env)

    def who(self, token: str) -> str | None:
        expected = secret(self.env)
        right = hmac.compare_digest(token.encode(), expected.encode())
        return ME if expected and right else None


class McpRoute:
    """Answers /mcp for `server`, an MCPServer from the `mcp` library, and passes
    everything else to the app.

    The token is the end of the link (/mcp/<token>), because ChatGPT can't send
    a header, or else an `Authorization: Bearer` header. Add this after
    PasswordGate, so it answers first: a chat app can't fill in the login form.
    """

    def __init__(self, app, *, server, tokens: Tokens) -> None:
        self.app, self.server, self.tokens = app, server, tokens
        self.endpoint = None
        # The same filter object each time, which a logger only keeps once.
        logging.getLogger("uvicorn.access").addFilter(_hide_token)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            # Made at each start, because the library's can only run once.
            self.endpoint = _endpoint(self.server)
            async with self.endpoint.router.lifespan_context(self.endpoint):
                await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if scope["type"] != "http" or not (path == PATH or path.startswith(PATH + "/")):
            await self.app(scope, receive, send)
            return
        in_link = path[len(PATH):].strip("/")
        who = self._who(scope, in_link)
        if who is None:
            # A wrong link gets no WWW-Authenticate: it can send a client looking
            # for a sign-in page there isn't.
            await JSONResponse({"detail": "MCP token required."}, status_code=401,
                               headers={} if in_link else {"WWW-Authenticate": "Bearer"})(
                scope, receive, send)
        elif scope["method"] != "POST":
            # There is no stream to open: a GET would be held until nginx gave up.
            await JSONResponse({"detail": "POST only."}, status_code=405,
                               headers={"Allow": "POST"})(scope, receive, send)
        else:
            await self.endpoint({**with_person(scope, who), "path": PATH,
                                 "raw_path": PATH.encode()}, receive, send)

    def _who(self, scope, in_link: str) -> str | None:
        """A refusal is logged with its reason, since all a chat app says is
        "connection issue". Never with what was sent, which may be nearly right."""
        if in_link:
            token, where = in_link, "link"
        else:
            header = HTTPConnection(scope).headers.get("authorization", "")
            scheme, _, token = header.partition(" ")
            token, where = token.strip(), "header"
            if not header:
                logger.warning("MCP request refused: no token")
                return None
            if scheme.lower() != "bearer":
                logger.warning("MCP request refused: the header is not a Bearer token")
                return None
        who = self.tokens.who(token) if token else None
        if who is None:
            logger.warning("MCP request refused: wrong token in the %s (%d characters)",
                           where, len(token))
        return who


def _endpoint(server):
    from mcp.server.transport_security import TransportSecuritySettings

    # Stateless and plain JSON: nothing to lose on a restart, and no stream for
    # nginx to hold back. Host check off: nginx passes on the public address,
    # which the library would refuse, and the token already keeps strangers out.
    return server.streamable_http_app(
        streamable_http_path=PATH, stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))


class _HideToken(logging.Filter):
    """uvicorn's access log writes every path, and so every token in a link."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and str(args[2]).startswith(PATH + "/"):
            record.args = (*args[:2], PATH + "/***", *args[3:])
        return True


_hide_token = _HideToken()
