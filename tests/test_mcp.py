import json
import logging
from contextlib import asynccontextmanager

import pytest
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from natpat_kit import McpRoute, OnePassword, OneToken, PasswordGate, person

TOKEN = "t0ken-for-tests"

server = MCPServer("Notes")


@server.tool()
def whoami(ctx: Context) -> dict:
    """Who is asking."""
    return {"person": person(ctx.request_context.request)}


events = []


@asynccontextmanager
async def lifespan(app):
    events.append("start")
    yield
    events.append("stop")


def make_app(tokens=None):
    async def home(request):
        return PlainTextResponse("home")
    return Starlette(routes=[Route("/", home), Route("/mcpx", home)], lifespan=lifespan, middleware=[
        Middleware(McpRoute, server=server, tokens=tokens or OneToken("MCP_TOKEN")),
        Middleware(PasswordGate, login=OnePassword("APP_PASSWORD", cookie_prefix="notes"), title="Notes")])


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MCP_TOKEN", TOKEN)
    monkeypatch.setenv("APP_PASSWORD", "pw")
    # A host the MCP library would refuse if its own host check were on.
    with TestClient(make_app(), base_url="https://example.test") as client:
        yield client


def rpc(client, path, method="ping", headers=None, **params):
    return client.post(path, headers={"accept": "application/json, text/event-stream",
                                      **(headers or {})},
                       json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})


def bearer(token):
    return {"authorization": f"Bearer {token}"}


def test_a_tool_runs_with_the_token_in_the_link(client):
    r = rpc(client, f"/mcp/{TOKEN}", "tools/call", name="whoami", arguments={})
    assert json.loads(r.json()["result"]["content"][0]["text"]) == {"person": "me"}


@pytest.mark.parametrize("path, headers", [
    (f"/mcp/{TOKEN}", {}), (f"/mcp/{TOKEN}/", {}), ("/mcp", bearer(TOKEN)), ("/mcp/", bearer(TOKEN)),
    ("/mcp", {"authorization": f"bearer  {TOKEN} "})])
def test_every_way_to_send_the_right_token(client, path, headers):
    assert rpc(client, path, headers=headers).status_code == 200


@pytest.mark.parametrize("path, headers", [
    ("/mcp", {}), ("/mcp/", {}), ("/mcp/nope", {}), (f"/mcp/{TOKEN}/x", {}),
    ("/mcp", bearer("nope")), ("/mcp", bearer("")), ("/mcp", {"authorization": f"Basic {TOKEN}"}),
    ("/mcp/nope", bearer(TOKEN)), ("/mcp/%C3%A9", {})])
def test_anything_else_is_refused(client, path, headers):
    assert rpc(client, path, headers=headers).status_code == 401


def test_a_refusal_says_bearer_only_where_a_header_was_expected(client):
    assert rpc(client, "/mcp").headers["www-authenticate"] == "Bearer"
    assert "www-authenticate" not in rpc(client, "/mcp/nope").headers


def test_no_token_configured_is_closed(client, monkeypatch):
    monkeypatch.setenv("MCP_TOKEN", " ")
    for path, headers in (("/mcp", {}), ("/mcp/", {}), ("/mcp", bearer("")), (f"/mcp/{TOKEN}", {})):
        assert rpc(client, path, headers=headers).status_code == 401


def test_an_unset_token_matches_nobody():
    assert OneToken("MCP_TOKEN").who("") is None


def test_get_is_405_so_it_is_not_held_open(client):
    r = client.get(f"/mcp/{TOKEN}")
    assert (r.status_code, r.headers["allow"]) == (405, "POST")
    assert client.get("/mcp/nope").status_code == 401


def test_everything_else_reaches_the_app(client):
    assert client.get("/").status_code == 401 and "password" in client.get("/").text
    assert client.get("/mcpx").json() == {"detail": "Password required."}


def test_the_apps_own_startup_and_shutdown_still_run(monkeypatch):
    monkeypatch.setenv("MCP_TOKEN", TOKEN)
    app = make_app()
    for _ in range(2):          # the MCP library's own part can only run once
        events.clear()
        with TestClient(app) as client:
            assert events == ["start"]
            assert rpc(client, f"/mcp/{TOKEN}").status_code == 200
        assert events == ["start", "stop"]


def test_a_failed_startup_is_still_a_failure(monkeypatch):
    @asynccontextmanager
    async def broken(app):
        raise OSError("no database")
        yield
    app = Starlette(lifespan=broken, middleware=[
        Middleware(McpRoute, server=server, tokens=OneToken("MCP_TOKEN"))])
    with pytest.raises(BaseException) as e:
        with TestClient(app):
            pass
    assert "no database" in repr(e.value) + repr(getattr(e.value, "exceptions", ""))


class TwoPeople:
    def who(self, token):
        return {"tok-a": "ann", "tok-b": "bob"}.get(token)


def test_an_app_can_look_tokens_up_itself():
    with TestClient(make_app(TwoPeople())) as client:
        r = rpc(client, "/mcp/tok-b", "tools/call", name="whoami", arguments={})
        assert json.loads(r.json()["result"]["content"][0]["text"]) == {"person": "bob"}
        assert rpc(client, "/mcp/tok-c").status_code == 401


@pytest.mark.parametrize("path, logged", [
    (f"/mcp/{TOKEN}", "/mcp/***"), (f"/mcp/{TOKEN}?a=b", "/mcp/***"),
    ("/mcp", "/mcp"), ("/api/x", "/api/x")])
def test_the_token_is_hidden_in_the_access_log(client, path, logged):
    record = logging.LogRecord("uvicorn.access", 20, "", 0, "", None, None)
    record.args = ("1.2.3.4", "POST", path, "1.1", 200)
    for f in logging.getLogger("uvicorn.access").filters:
        f.filter(record)
    assert record.args == ("1.2.3.4", "POST", logged, "1.1", 200)


@pytest.mark.parametrize("path, headers, reason", [
    ("/mcp", {}, "no token"), ("/mcp/wr0ng", {}, "wrong token in the link"),
    ("/mcp", bearer("wr0ng"), "wrong token in the header"),
    ("/mcp", {"authorization": "wr0ng"}, "not a Bearer token")])
def test_a_refusal_logs_why_but_never_what_was_sent(client, caplog, path, headers, reason):
    rpc(client, path, headers=headers)
    [message] = [r.getMessage() for r in caplog.records if r.name == "natpat_kit"]
    assert reason in message and "wr0ng" not in message
