"""Lets chat apps reach an app's MCP server, behind a token."""
from __future__ import annotations

import hmac
import logging
from typing import Protocol

from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse

from natpat_kit.accounts import Accounts
from natpat_kit.people import ME, with_person
from natpat_kit.secrets import require_secrets, secret

PATH = "/mcp"

logger = logging.getLogger("natpat_kit")


class Tokens(Protocol):
    """How McpRoute checks a token. Write your own to look them up somewhere."""

    def who(self, token: str) -> str | None:
        """The person this token belongs to, or None."""


class OneToken:
    """One token, in an environment variable. Refuses to start
    without it, except in DEV_MODE, where no token means nobody gets in."""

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

    With Accounts, chat apps sign the person in: they are given only /mcp, and
    find the rest themselves. `old_links` keeps an app's earlier token links
    working while people reconnect.

    With any other Tokens, the token is the end of the link (/mcp/<token>), or an
    `Authorization: Bearer` header.

    Add this after the gate, so it answers first: a chat app can't fill in a form.
    """

    def __init__(self, app, *, server, tokens: Tokens | Accounts,
                 old_links: Tokens | None = None) -> None:
        self.app, self.server = app, server
        self.accounts = tokens if isinstance(tokens, Accounts) else None
        self.links = old_links if isinstance(tokens, Accounts) else tokens
        self.oauth, self.oauth_paths = None, set()
        if self.accounts:
            from starlette.routing import Router

            from natpat_kit.oauth import routes
            found = routes(self.accounts, getattr(server, "name", "") or "App")
            self.oauth, self.oauth_paths = Router(found), {r.path for r in found}
            self.accounts.connector = True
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
        if scope["type"] == "http" and path in self.oauth_paths:
            await self.oauth(scope, receive, send)
            return
        if scope["type"] != "http" or not (path == PATH or path.startswith(PATH + "/")):
            await self.app(scope, receive, send)
            return
        in_link = path[len(PATH):].strip("/")
        who = self._who(scope, in_link)
        if who and self.accounts and not await self.accounts.still_allowed(who):
            logger.warning("MCP request refused: this person has to sign in to the app again")
            who = None
        if who is None:
            await self._refusal(scope, in_link)(scope, receive, send)
        elif scope["method"] != "POST":
            # There is no stream to open: a GET would be held until nginx gave up.
            await JSONResponse({"detail": "POST only."}, status_code=405,
                               headers={"Allow": "POST"})(scope, receive, send)
        else:
            await self.endpoint({**with_person(scope, who), "path": PATH,
                                 "raw_path": PATH.encode()}, receive, send)

    def _refusal(self, scope, in_link: str) -> JSONResponse:
        headers = {}
        # A wrong link says nothing about signing in: the link itself needs replacing.
        if not in_link:
            headers["WWW-Authenticate"] = "Bearer"
            if self.accounts:
                from natpat_kit.oauth import PROTECTED_PATH
                where = f'resource_metadata="{self.accounts.public_url}{PROTECTED_PATH}"'
                sent = HTTPConnection(scope).headers.get("authorization")
                headers["WWW-Authenticate"] = (
                    f'Bearer error="invalid_token", {where}' if sent else f"Bearer {where}")
        return JSONResponse({"detail": "MCP token required."}, status_code=401, headers=headers)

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
                # With accounts this is how every chat app starts.
                if not self.accounts:
                    logger.warning("MCP request refused: no token")
                return None
            if scheme.lower() != "bearer":
                logger.warning("MCP request refused: the header is not a Bearer token")
                return None
        who = None
        if token and self.accounts and not in_link:
            who = self.accounts.who_token(token)
        if token and who is None and self.links:
            who = self.links.who(token)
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
