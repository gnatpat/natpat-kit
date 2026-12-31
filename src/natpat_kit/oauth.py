"""Lets ChatGPT and Claude sign a person in, with OAuth. The `mcp` library speaks
it; this keeps what was handed out, and says who may be sent where."""
from __future__ import annotations

import json
import logging
import secrets
import time

from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams,
                                      AuthorizeError, RefreshToken, RegistrationError, TokenError,
                                      construct_redirect_uri)
from mcp.server.auth.routes import build_metadata, create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.responses import JSONResponse
from starlette.routing import Route

from natpat_kit.accounts import DAY, Accounts, Key

logger = logging.getLogger("natpat_kit")

ACCESS_SECONDS = 60 * 60
REFRESH_SECONDS = 90 * DAY
# ChatGPT renews from several machines at once. Without this the slower one
# would be told to sign in again.
REPLACED_SECONDS = 60
ASK_SECONDS = 10 * 60
CODE_SECONDS = 60
# Chat apps introduce themselves, so anyone can. Those nobody allowed are
# forgotten, oldest first.
MAX_UNUSED_CLIENTS = 200
MAX_CLIENT_NAME = 60
# And a person is only ever sent back to one of these.
CHAT_APPS = {("https", "chatgpt.com"), ("https", "claude.ai"), ("https", "claude.com"),
             ("http", "localhost"), ("http", "127.0.0.1")}


def question(accounts: Accounts, ask: str) -> Key | None:
    return accounts.find("ask", ask)


def answer(accounts: Accounts, ask: str, person: str | None) -> str | None:
    """Where to send the browser: back to the chat app with a code, or with a
    refusal when person is None. None if it was already answered."""
    asked = question(accounts, ask)
    if not asked or not accounts.take("ask", ask):
        return None
    params = asked.data["params"]
    if person is None:
        return construct_redirect_uri(params["redirect_uri"], error="access_denied",
                                      state=params["state"])
    code = accounts.give("code", CODE_SECONDS, person=person, data=asked.data)
    return construct_redirect_uri(params["redirect_uri"], code=code, state=params["state"])


class Provider:
    """What the mcp library asks for."""

    def __init__(self, accounts: Accounts) -> None:
        self.accounts = accounts
        self.resource = accounts.public_url + "/mcp"

    # --- chat apps introducing themselves ---

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        rows = self.accounts.run("SELECT data FROM clients WHERE id = ?", client_id)
        return OAuthClientInformationFull.model_validate_json(rows[0][0]) if rows else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = client_info.redirect_uris or []
        if not uris or not all((u.scheme, u.host) in CHAT_APPS for u in uris):
            logger.warning("a chat app was refused: it would send people to %r",
                           [str(u)[:100] for u in uris])
            raise RegistrationError("invalid_redirect_uri", "not a chat app this server knows")
        with self.accounts.together():
            self.accounts.run("INSERT INTO clients (id, data, created) VALUES (?, ?, ?)",
                              client_info.client_id, client_info.model_dump_json(),
                              int(time.time()))
            self.accounts.run("DELETE FROM clients WHERE used = 0 AND id NOT IN (SELECT id FROM "
                              "clients WHERE used = 0 ORDER BY rowid DESC LIMIT ?)",
                              MAX_UNUSED_CLIENTS)

    # --- asking the person ---

    async def authorize(self, client: OAuthClientInformationFull,
                        params: AuthorizationParams) -> str:
        if params.resource and params.resource.rstrip("/") != self.resource:
            raise AuthorizeError("invalid_target", "that is not this server")
        name = " ".join((client.client_name or "").split())[:MAX_CLIENT_NAME] or "A chat app"
        ask = self.accounts.give("ask", ASK_SECONDS, data={
            "client": client.client_id, "name": name, "params": params.model_dump(mode="json")})
        return f"{self.accounts.public_url}/allow?ask={ask}"

    # --- swapping codes for tokens ---

    async def load_authorization_code(self, client, authorization_code):
        found = self.accounts.find("code", authorization_code)
        if not found or found.data["client"] != client.client_id:
            return None
        p = found.data["params"]
        return AuthorizationCode(
            code=authorization_code, scopes=p["scopes"] or [], expires_at=found.expires,
            client_id=client.client_id, code_challenge=p["code_challenge"],
            redirect_uri=p["redirect_uri"], resource=p["resource"], subject=found.person,
            redirect_uri_provided_explicitly=p["redirect_uri_provided_explicitly"])

    async def exchange_authorization_code(self, client, authorization_code) -> OAuthToken:
        with self.accounts.together():
            found = self.accounts.find("code", authorization_code.code)
            if not found or not self.accounts.take("code", authorization_code.code):
                raise TokenError("invalid_grant", "code already used")
            connection = secrets.token_hex(8)
            self.accounts.run("INSERT INTO connections VALUES (?, ?, ?, ?, ?)", connection,
                              found.person, client.client_id, found.data["name"], int(time.time()))
            self.accounts.run("UPDATE clients SET used = 1 WHERE id = ?", client.client_id)
            return self._tokens(client, found.person, connection, authorization_code.scopes)

    async def load_refresh_token(self, client, refresh_token):
        found = self.accounts.find("refresh", refresh_token)
        if not found or found.data["client"] != client.client_id:
            return None
        return RefreshToken(token=refresh_token, client_id=client.client_id,
                            scopes=found.data["scopes"], expires_at=found.expires,
                            subject=found.person)

    async def exchange_refresh_token(self, client, refresh_token, scopes) -> OAuthToken:
        with self.accounts.together():
            found = self.accounts.find("refresh", refresh_token.token)
            if not found:
                raise TokenError("invalid_grant", "refresh token already used")
            self.accounts.expire_in("refresh", refresh_token.token, REPLACED_SECONDS)
            return self._tokens(client, found.person, found.connection, scopes)

    def _tokens(self, client, person, connection, scopes) -> OAuthToken:
        data = {"client": client.client_id, "scopes": scopes}

        def give(kind: str, seconds: int) -> str:
            return self.accounts.give(kind, seconds, person=person, connection=connection, data=data)

        return OAuthToken(access_token=give("access", ACCESS_SECONDS),
                          refresh_token=give("refresh", REFRESH_SECONDS),
                          expires_in=ACCESS_SECONDS, scope=" ".join(scopes) or None)

    # --- using them ---

    async def load_access_token(self, token: str) -> AccessToken | None:
        found = self.accounts.find("access", token)
        return AccessToken(token=token, client_id=found.data["client"],
                           scopes=found.data["scopes"], expires_at=found.expires,
                           subject=found.person) if found else None

    async def revoke_token(self, token) -> None:
        found = (self.accounts.find("access", token.token)
                 or self.accounts.find("refresh", token.token))
        if found and found.person and found.connection:
            self.accounts.disconnect(found.person, found.connection)


PROTECTED_PATH = "/.well-known/oauth-protected-resource"


def routes(accounts: Accounts, name: str) -> list[Route]:
    """Everything is under the app's own path. Chat apps look for the settings in
    several places, and these are the ones the app can answer."""
    url = accounts.public_url
    registration = ClientRegistrationOptions(enabled=True)
    revocation = RevocationOptions(enabled=True)
    settings = json.loads(build_metadata(AnyHttpUrl(url), None, registration, revocation)
                          .model_dump_json(exclude_none=True))
    # The library accepts chat apps with no secret of their own but doesn't say so.
    settings["token_endpoint_auth_methods_supported"].append("none")
    # pydantic adds a slash to a bare host, and chat apps compare this exactly.
    settings["issuer"] = url

    async def protected_resource(request):
        return JSONResponse({"resource": url + "/mcp", "authorization_servers": [url],
                             "bearer_methods_supported": ["header"], "resource_name": name})

    async def authorization_server(request):
        return JSONResponse(settings)

    library = create_auth_routes(Provider(accounts), AnyHttpUrl(url),
                                 client_registration_options=registration,
                                 revocation_options=revocation)
    return [Route(PROTECTED_PATH, protected_resource),
            Route(PROTECTED_PATH + "/mcp", protected_resource),
            Route("/.well-known/oauth-authorization-server", authorization_server),
            Route("/.well-known/openid-configuration", authorization_server),
            *(r for r in library if "well-known" not in r.path)]
