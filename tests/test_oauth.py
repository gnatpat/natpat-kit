"""Plays the part of a chat app."""
import base64
import hashlib
import logging
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.testclient import TestClient

from natpat_kit import AccountGate, Accounts, McpRoute, OneToken, person
from natpat_kit import accounts as module
from natpat_kit import oauth

URL = "https://example.test/notes"
BACK = "https://chatgpt.com/connector/oauth/abc"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()

server = MCPServer("Notes")


@server.tool()
def whoami(ctx: Context) -> str:
    """Who is asking."""
    return person(ctx.request_context.request)


@pytest.fixture
def accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "_N", 2)
    monkeypatch.delenv("DEV_MODE")
    return Accounts(str(tmp_path / "a.db"), public_url=URL)


@pytest.fixture
def make(accounts):
    def make(**options):
        app = Starlette(middleware=[
            Middleware(McpRoute, server=server, tokens=accounts, **options),
            Middleware(AccountGate, accounts=accounts, title="Notes")])
        return TestClient(app, base_url="https://example.test", follow_redirects=False,
                          headers={"accept": "text/html"})
    return make


@pytest.fixture
def c(accounts, make):
    """Signed in as Sam, who is person 1."""
    with make() as c:
        c.post(accounts.invite().removeprefix(URL),
               data={"name": "Sam", "password": "correct horse", "again": "correct horse"})
        yield c


def local(url):
    assert url.startswith(URL + "/"), url
    return url[len(URL):]


def rpc(c, token=None, method="ping", path="/mcp", **params):
    return c.post(path, headers={"accept": "application/json, text/event-stream",
                                 **({"authorization": f"Bearer {token}"} if token else {})},
                  json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})


def register(c, uri=BACK, auth="none", name="Chat <b>"):
    return c.post("/register", json={"client_name": name, "redirect_uris": [uri],
                                     "token_endpoint_auth_method": auth,
                                     "grant_types": ["authorization_code", "refresh_token"]})


def ask(c, client, **extra):
    r = c.get("/authorize", params={"client_id": client["client_id"], "redirect_uri": BACK,
                                    "response_type": "code", "code_challenge": CHALLENGE,
                                    "code_challenge_method": "S256", "state": "s1",
                                    "resource": URL + "/mcp", **extra})
    return r.headers["location"]


def allow(c, page, do="allow"):
    return c.post("/allow", data={"ask": parse_qs(urlparse(page).query)["ask"][0], "do": do})


def code_from(r):
    assert r.status_code == 303 and r.headers["location"].startswith(BACK + "?")
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["state"] == ["s1"]
    return q["code"][0]


def token(c, client, **form):
    secret = client.get("client_secret")
    return c.post("/token", data={"client_id": client["client_id"],
                                  **({"client_secret": secret} if secret else {}), **form})


def swap(c, client, code, verifier=VERIFIER):
    return token(c, client, grant_type="authorization_code", code=code, redirect_uri=BACK,
                 code_verifier=verifier)


def renew(c, client, refresh):
    return token(c, client, grant_type="refresh_token", refresh_token=refresh)


def connect(c, **options):
    client = register(c, **options).json()
    return client, swap(c, client, code_from(allow(c, ask(c, client)))).json()


def later(monkeypatch, seconds):
    now = module.time.time() + seconds
    monkeypatch.setattr(module.time, "time", lambda: now)


@pytest.mark.parametrize("auth", ["none", "client_secret_post"])
@pytest.mark.parametrize("settings", ["openid-configuration", "oauth-authorization-server"])
def test_a_chat_app_needs_only_the_address(c, auth, settings):
    r = rpc(c)
    assert r.status_code == 401
    where = r.headers["www-authenticate"].split('resource_metadata="')[1].split('"')[0]
    protected = c.get(local(where)).json()
    assert protected["resource"] == URL + "/mcp"
    [issuer] = protected["authorization_servers"]
    found = c.get(f"{issuer.removeprefix(URL)}/.well-known/{settings}").json()
    assert found["issuer"] == issuer and "none" in found["token_endpoint_auth_methods_supported"]
    assert [local(found[k + "_endpoint"]) for k in ("registration", "authorization", "token")] == [
        "/register", "/authorize", "/token"]
    client = register(c, auth=auth).json()
    page = ask(c, client)
    shown = c.get(local(page))
    assert "Chat &lt;b&gt;" in shown.text and "chatgpt.com" in shown.text and "Sam" in shown.text
    # A browser counts the way back as part of the form, and would block it.
    assert "form-action" not in shown.headers["content-security-policy"]
    got = swap(c, client, code_from(allow(c, page))).json()
    said = rpc(c, got["access_token"], "tools/call", name="whoami", arguments={}).json()
    assert said["result"]["content"][0]["text"] == "1"


def test_signed_out_you_sign_in_first_and_come_back_to_the_question(c):
    client = register(c).json()
    c.cookies.clear()
    page = local(ask(c, client))
    assert allow(c, URL + page).status_code == 401
    shown = c.get(page)
    assert shown.status_code == 401 and f'value="{page}"' in shown.text
    r = c.post("/login", data={"name": "Sam", "password": "correct horse", "next": page})
    assert r.headers["location"] == page
    code_from(allow(c, URL + page))


def test_a_code_works_once_and_only_for_who_asked(c, monkeypatch):
    client = register(c).json()
    code = code_from(allow(c, ask(c, client)))
    assert swap(c, client, code, verifier="w" * 64).status_code == 400
    assert swap(c, register(c).json(), code).status_code == 400
    assert swap(c, client, code).status_code == 200
    assert swap(c, client, code).status_code == 400
    code = code_from(allow(c, ask(c, client)))
    later(monkeypatch, oauth.CODE_SECONDS + 1)
    assert swap(c, client, code).status_code == 400


def test_a_question_is_answered_once(c):
    page = ask(c, register(c).json())
    refused = allow(c, page, "refuse").headers["location"]
    assert "error=access_denied" in refused and "code=" not in refused
    assert allow(c, page).status_code == 400
    assert c.get("/allow").status_code == 400


def test_renewing_works_from_two_machines_at_once_but_not_much_later(c, monkeypatch):
    client, got = connect(c)
    first, second = (renew(c, client, got["refresh_token"]).json() for _ in range(2))
    assert first["refresh_token"] != second["refresh_token"]
    later(monkeypatch, oauth.REPLACED_SECONDS + 1)
    assert renew(c, client, got["refresh_token"]).status_code == 400
    for new in (first, second):
        assert rpc(c, new["access_token"]).status_code == 200
        assert renew(c, client, new["refresh_token"]).status_code == 200


def test_a_renewal_belongs_to_the_chat_app_it_was_given_to(c):
    _, got = connect(c)
    assert renew(c, register(c).json(), got["refresh_token"]).status_code == 400


def test_tokens_run_out(c, monkeypatch):
    client, got = connect(c)
    later(monkeypatch, oauth.ACCESS_SECONDS + 1)
    r = rpc(c, got["access_token"])
    assert r.status_code == 401 and 'error="invalid_token"' in r.headers["www-authenticate"]
    assert renew(c, client, got["refresh_token"]).status_code == 200
    later(monkeypatch, oauth.REFRESH_SECONDS + 1)
    assert "Disconnect" not in c.get("/account").text


@pytest.mark.parametrize("kind", ["refresh_token", "session"])
def test_only_an_access_token_opens_the_connector(c, kind):
    _, got = connect(c)
    assert rpc(c, {**got, "session": c.cookies["app_session"]}[kind]).status_code == 401
    assert c.get("/account", headers={"cookie": f"app_session={got['access_token']}"}).status_code == 401


def test_disconnecting_a_chat_app_stops_that_one_only(c, accounts):
    client, got = connect(c, name="ChatGPT")
    other, kept = connect(c, name="Claude")
    page = c.get("/account").text
    assert "ChatGPT" in page and "Claude" in page
    [first, _] = accounts.connections("1")
    accounts.disconnect("2", first.id)                  # not theirs to disconnect
    assert rpc(c, got["access_token"]).status_code == 200
    c.post("/account", data={"do": "disconnect", "connection": first.id})
    assert rpc(c, got["access_token"]).status_code == 401
    assert renew(c, client, got["refresh_token"]).status_code == 400
    assert rpc(c, kept["access_token"]).status_code == 200


def test_a_chat_app_can_disconnect_itself(c, accounts):
    client, got = connect(c, auth="client_secret_post")
    c.post("/revoke", data={"token": got["refresh_token"], "client_id": client["client_id"],
                            "client_secret": client["client_secret"]})
    assert rpc(c, got["access_token"]).status_code == 401 and not accounts.connections("1")


def test_removing_someone_stops_their_chat_apps(c, accounts):
    client, got = connect(c)
    code = code_from(allow(c, ask(c, client)))
    accounts.remove("Sam")
    assert rpc(c, got["access_token"]).status_code == 401
    assert renew(c, client, got["refresh_token"]).status_code == 400
    assert swap(c, client, code).status_code == 400


@pytest.mark.parametrize("uri", ["https://evil.test/", "https://chatgpt.com.evil.test/",
                                 "http://chatgpt.com/", "https://chatgpt.com@evil.test/",
                                 "http://localhost:1@evil.test/", "http://localhost.evil.test/"])
def test_people_are_only_ever_sent_back_to_a_chat_app(c, uri):
    assert register(c, uri).status_code == 400


def test_programs_on_your_own_computer_are_fine(c):
    assert register(c, "http://localhost:51234/callback").status_code == 201


def test_a_token_for_another_server_is_not_given(c):
    assert "error=invalid_target" in ask(c, register(c).json(), resource="https://other.test/mcp")


def test_strangers_registering_cannot_push_out_one_that_was_allowed(c, monkeypatch):
    monkeypatch.setattr(oauth, "MAX_UNUSED_CLIENTS", 3)
    client, got = connect(c)
    unused = [register(c).json() for _ in range(5)]
    assert renew(c, client, got["refresh_token"]).status_code == 200
    known = [c.get("/authorize", params={
        "client_id": u["client_id"], "redirect_uri": BACK, "response_type": "code",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256"}).status_code == 302
        for u in unused]
    assert known == [False, False, True, True, True]


def test_an_old_link_keeps_working_beside_the_sign_in(accounts, make, monkeypatch):
    monkeypatch.setenv("MCP_TOKEN", "0ld-link")
    with make(old_links=OneToken("MCP_TOKEN")) as c:
        assert rpc(c, path="/mcp/0ld-link").status_code == 200
        assert rpc(c, "0ld-link").status_code == 200
        r = rpc(c, path="/mcp/nope")
        assert r.status_code == 401 and "www-authenticate" not in r.headers


def test_without_old_links_a_token_in_the_link_is_never_enough(c):
    _, got = connect(c)
    assert rpc(c, path="/mcp/" + got["access_token"]).status_code == 401


def test_nothing_handed_out_is_kept_or_logged_as_it_is(c, accounts, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    _, got = connect(c)
    rpc(c, got["refresh_token"])
    kept = (tmp_path / "a.db").read_bytes()
    for value in (got["access_token"], got["refresh_token"]):
        assert value.encode() not in kept and value not in caplog.text
