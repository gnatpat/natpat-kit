"""Signing in at an OpenID Connect provider."""
import asyncio
import base64
import hashlib
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from natpat_kit import AccountGate, Accounts, person
from natpat_kit import accounts as accounts_module
from natpat_kit import identity
from natpat_kit.__main__ import main
from natpat_kit.mcp import McpRoute

AT = "https://login.test/accounts"
URL = "https://example.test"
DAY = 24 * 60 * 60


class Provider:
    """Answers as Authelia does: an id_token with little in it, and the rest from userinfo."""

    def __init__(self):
        self.codes, self.renewals, self.calls = {}, {}, []
        self.people = {"sam": ["notes"], "alex": ["notes"]}
        self.down, self.token, self.n = False, {}, 0
        self.renews, self.accepted = True, 0    # how often someone saw the Accept page

    def call(self, url, *, form=None, basic="", bearer=""):
        self.calls.append((url, form))
        if self.down:
            raise identity.NoAnswer("down")
        if url.endswith("openid-configuration"):
            return 200, {"issuer": AT, "authorization_endpoint": AT + "/authorize",
                         "token_endpoint": AT + "/token", "userinfo_endpoint": AT + "/userinfo",
                         "scopes_supported": ["openid", "offline_access"]}
        if url.endswith("/userinfo"):
            name = bearer.removeprefix("access-")
            if name not in self.people:
                return 200, {"sub": "?"}
            return 200, {"sub": f"id-{name}", "preferred_username": name,
                         "groups": self.people[name]}
        assert base64.b64decode(basic).decode() == "notes:app%2Fsecret"
        if form["grant_type"] == "refresh_token":
            name = self.renewals.pop(form["refresh_token"], None)
            if not name:
                return 400, {"error": "invalid_grant"}
            return 200, {"access_token": f"access-{name}", "refresh_token": self.renewal(name)}
        name, asked = self.codes.pop(form["code"], (None, {}))
        made = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest())
        if not name or asked["code_challenge"] != made.rstrip(b"=").decode() \
                or form["redirect_uri"] != asked["redirect_uri"]:
            return 400, {"error": "invalid_grant"}
        claims = {"iss": AT, "aud": ["notes"], "sub": f"id-{name}", "nonce": asked["nonce"],
                  "exp": time.time() + 60, **self.token}
        part = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        return 200, {"id_token": f"x.{part}.x", "access_token": f"access-{name}",
                     **({"refresh_token": self.renewal(name)}
                        if "offline_access" in asked["scope"] and self.renews else {})}

    def renewal(self, name):
        self.n += 1
        self.renewals[f"r{self.n}"] = name
        return f"r{self.n}"

    def sign_in(self, address, name):
        """What the browser brings back after signing in there."""
        asked = dict(parse_qsl(urlsplit(address).query))
        assert address.startswith(AT + "/authorize?") and asked["redirect_uri"] == URL + "/login/back"
        self.accepted += "offline_access" in asked["scope"]
        code = f"code{len(self.calls)}"
        self.codes[code] = (name, asked)
        return f"/login/back?code={code}&state={asked['state']}"


@pytest.fixture
def provider(monkeypatch):
    provider = Provider()
    monkeypatch.setattr(identity, "call", provider.call)
    return provider


@pytest.fixture
def settings(monkeypatch, tmp_path, provider):
    monkeypatch.setattr(accounts_module, "_N", 2)
    monkeypatch.delenv("DEV_MODE")
    for name, value in {"ACCOUNTS_DB": str(tmp_path / "a.db"), "PUBLIC_URL": URL, "SIGN_IN_AT": AT,
                        "SIGN_IN_ID": "notes", "SIGN_IN_SECRET": "app/secret",
                        "SIGN_IN_GROUP": "notes", "SIGN_IN_ADDS_PEOPLE": "1",
                        "SIGN_OUT_AT": AT + "/logout"}.items():
        monkeypatch.setenv(name, value)
    return monkeypatch


@pytest.fixture
def accounts(settings):
    return Accounts(cookie_prefix="notes")


async def hello(request):
    return JSONResponse({"person": person(request)})


def browser(accounts, **gate):
    app = Starlette(routes=[Route("/", hello), Route("/gym", hello)],
                    middleware=[Middleware(AccountGate, accounts=accounts, title="Notes <x>",
                                           keep_params={"id"}, **gate)])
    return TestClient(app, base_url=URL, follow_redirects=False,
                      headers={"accept": "text/html", "x-forwarded-proto": "https"})


def sign_in(c, provider, name="sam", address="/login"):
    r = c.get(provider.sign_in(c.get(address).headers["location"], name))
    if r.headers.get("location", "").startswith(AT):        # once more, for a renewal
        r = c.get(provider.sign_in(r.headers["location"], name))
    return r


def who(c):
    r = c.get("/", headers={"accept": "application/json"})
    return r.json().get("person") if r.status_code == 200 else None


def joined(settings, name="sam"):
    """An app from when it had its own passwords, and a browser signed in to it."""
    settings.delenv("SIGN_IN_AT")
    accounts = Accounts(cookie_prefix="notes")
    cookie = accounts.join(accounts.invite().rpartition("/")[2], name, "correct horse")
    settings.setenv("SIGN_IN_AT", AT)
    accounts = Accounts(cookie_prefix="notes")
    c = browser(accounts)
    c.cookies.set("notes_session", cookie)
    return accounts, c


def later(accounts, seconds):
    accounts.run("UPDATE logins SET checked = checked - ?", seconds)
    accounts.identity._retry.clear()


# --- signing in ---

def test_signed_out_it_offers_a_button_and_is_still_a_401(accounts):
    c = browser(accounts)
    r = c.get("/gym?id=7&x=1")
    assert r.status_code == 401 and 'name="password"' not in r.text
    assert 'href="/login?next=%2Fgym%3Fid%3D7"' in r.text and "Sign in with login.test" in r.text
    assert c.get("/", headers={"accept": "*/*"}).json() == {"detail": "Password required."}


def test_signing_in_makes_a_person_and_returns_to_the_page(accounts, provider):
    c = browser(accounts)
    r = sign_in(c, provider, address="/login?next=/gym%3Fid%3D7%26x%3D1")
    assert r.status_code == 303 and r.headers["location"] == "/gym?id=7"
    cookie = next(v for v in r.headers.get_list("set-cookie") if v.startswith("notes_session="))
    assert all(part in cookie for part in ("HttpOnly", "SameSite=lax", "Secure"))
    assert who(c) == "1" and accounts.name("1") == "sam"
    assert c.get("/login").headers["location"] == "/"


def test_the_same_login_is_the_same_person_and_another_is_not(accounts, provider):
    a, b, other = browser(accounts), browser(accounts), browser(accounts)
    sign_in(a, provider), sign_in(b, provider), sign_in(other, provider, "alex")
    assert (who(a), who(b), who(other)) == ("1", "1", "2")


def test_only_the_first_sign_in_asks_for_a_renewal_and_later_ones_keep_it(accounts, provider):
    laptop, phone = browser(accounts), browser(accounts)
    assert sign_in(laptop, provider, address="/login?next=/gym").headers["location"] == "/gym"
    assert provider.accepted == 1
    kept = accounts.login_of("1").renewal
    assert sign_in(phone, provider, address="/login?next=/gym").headers["location"] == "/gym"
    assert provider.accepted == 1 and accounts.login_of("1").renewal == kept
    sign_in(browser(accounts), provider, "alex")
    assert provider.accepted == 2                   # someone else's first
    later(accounts, 3601)
    assert who(phone) == who(laptop) == "1"


def test_after_a_lapse_it_asks_for_a_renewal_again(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    provider.renewals.clear()
    later(accounts, 3601)
    assert who(c) is None
    sign_in(c, provider)
    assert provider.accepted == 2 and accounts.login_of("1").renewal
    later(accounts, 3601)
    assert who(c) == "1"


def test_someone_without_access_isnt_asked_to_accept_anything(accounts, provider):
    provider.people["sam"] = []
    assert sign_in(browser(accounts), provider).status_code == 403 and provider.accepted == 0


def test_a_provider_that_never_gives_renewals_is_asked_once_each_time(accounts, provider):
    provider.renews = False
    c = browser(accounts)
    assert sign_in(c, provider).status_code == 303 and who(c) == "1" and provider.accepted == 1


def test_it_never_returns_to_another_site(accounts, provider):
    for bad in ("//evil.test", "https://evil.test", "/\\evil.test", "/../x"):
        assert sign_in(browser(accounts), provider,
                       address="/login?next=" + bad).headers["location"] == "/"


def test_only_the_browser_that_set_off_can_arrive(accounts, provider):
    mine, theirs = browser(accounts), browser(accounts)
    back = provider.sign_in(mine.get("/login").headers["location"], "alex")
    assert theirs.get(back).status_code == 403
    theirs.get("/login")
    assert theirs.get(back).status_code == 403 and who(theirs) is None
    assert mine.get(back).status_code == 303
    assert mine.get(back).status_code in (403, 503) and who(mine) is None       # and only once


def test_someone_without_access_never_becomes_a_person(accounts, provider):
    provider.people["sam"] = ["other"]
    c = browser(accounts)
    r = sign_in(c, provider)
    assert r.status_code == 403 and "You don&#x27;t have Notes &lt;x&gt; yet" in r.text
    state = dict(parse_qsl(urlsplit(c.get("/login").headers["location"]).query))["state"]
    r = c.get(f"/login/back?error=access_denied&state={state}")
    assert r.status_code == 403 and "let in" in r.text
    assert who(c) is None and accounts.people() == []


@pytest.mark.parametrize("token", [
    {"aud": ["other"]}, {"aud": "other"}, {"iss": "https://evil.test"}, {"nonce": "x"},
    {"exp": 5}, {"sub": ""}, {"sub": 7}, {"sub": "id-alex"}, {"aud": ["notes", "x"], "azp": "x"}])
def test_proof_that_isnt_for_this_app_and_this_trip_is_refused(accounts, provider, token):
    provider.token = token
    c = browser(accounts)
    assert sign_in(c, provider).status_code == 503
    assert who(c) is None and accounts.people() == []


def test_while_the_provider_is_down_nobody_new_gets_in(accounts, provider):
    c = browser(accounts)
    provider.down = True
    r = c.get("/login")
    assert r.status_code == 503 and "login.test isn&#x27;t answering" in r.text
    provider.down = False
    back = provider.sign_in(c.get("/login").headers["location"], "sam")
    provider.down = True
    assert c.get(back).status_code == 503 and who(c) is None


def test_without_adding_people_only_those_with_a_link_get_in(settings, provider):
    settings.delenv("SIGN_IN_ADDS_PEOPLE")
    accounts = Accounts(cookie_prefix="notes")
    c = browser(accounts)
    assert "need an invitation" in sign_in(c, provider).text
    path = urlsplit(accounts.invite()).path
    assert "Join Notes &lt;x&gt;" in c.get(path).text and c.get(path).status_code == 200
    key = path.rpartition("/")[2]
    assert sign_in(c, provider, address=f"/login?join={key}").status_code == 303
    assert who(c) == "1" and accounts.name("1") == "sam"
    assert c.get(path).status_code == 404
    c2 = browser(accounts)
    assert sign_in(c2, provider, "alex", address=f"/login?join={key}").status_code == 403


def test_a_link_cant_give_one_login_two_people(accounts, provider):
    sign_in(browser(accounts), provider)
    key = accounts.invite("other").rpartition("/")[2]
    assert "as someone else" in sign_in(browser(accounts), provider, address=f"/login?join={key}").text
    assert accounts.joining(key)        # and it still works for whoever it was for


# --- moving from passwords ---

def test_turning_it_on_signs_nobody_out(settings, provider):
    accounts, c = joined(settings)
    assert who(c) == "1" and provider.calls == []


def test_someone_with_an_old_link_who_hasnt_joined_isnt_cut_off_until_removed(accounts):
    accounts.invite("alex")
    allowed = lambda who: asyncio.run(accounts.still_allowed(who))
    assert allowed("1") and not allowed("2")
    accounts.remove("alex")
    assert not allowed("1")


def test_someone_moves_over_by_signing_in_and_keeps_their_number(settings, provider, capsys):
    accounts, c = joined(settings, "Sam")
    main(["people"])
    assert "still has a password here" in capsys.readouterr().out
    assert sign_in(c, provider).status_code == 303
    assert who(c) == "1" and not accounts.has_password("1") and len(accounts.people()) == 1
    main(["people"])
    assert "password" not in capsys.readouterr().out
    c2 = browser(accounts)
    sign_in(c2, provider)
    assert who(c2) == "1"


def test_someone_else_on_their_browser_doesnt_get_their_things(settings, provider):
    accounts, c = joined(settings)
    r = sign_in(c, provider, "alex")
    assert r.status_code == 403 and "hasn&#x27;t moved" in r.text
    assert accounts.login_of("1") is None and len(accounts.people()) == 1


def test_the_same_name_isnt_enough_without_their_browser_or_a_link(settings, provider):
    accounts, _ = joined(settings)
    c = browser(accounts)
    assert "hasn&#x27;t moved" in sign_in(c, provider).text and who(c) is None
    key = accounts.reset("sam").rpartition("/")[2]
    assert sign_in(c, provider, address=f"/login?join={key}").status_code == 303
    assert who(c) == "1"


def test_leaving_gives_them_a_password_and_the_same_number(settings, provider):
    accounts = Accounts(cookie_prefix="notes")
    sign_in(browser(accounts), provider)
    settings.delenv("SIGN_IN_AT")
    accounts = Accounts(cookie_prefix="notes")
    assert accounts.sign_in({"name": "sam", "password": ""}) is None
    cookie = accounts.join(accounts.reset("sam").rpartition("/")[2], "", "correct horse")
    assert accounts.who(cookie) == "1" and accounts.login_of("1") is None
    assert accounts.who(accounts.sign_in({"name": "sam", "password": "correct horse"})) == "1"


def test_changing_provider_means_proving_yourself_again(settings, provider):
    accounts = Accounts(cookie_prefix="notes")
    c = browser(accounts)
    sign_in(c, provider)
    accounts.run("UPDATE logins SET place = 'https://old.test'")
    assert who(c) is None


# --- whether they may still come in ---

def test_it_asks_at_most_hourly(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    before = len(provider.calls)
    assert who(c) == "1" and len(provider.calls) == before
    later(accounts, 3601)
    assert who(c) == who(c) == "1" and len(provider.calls) == before + 2   # renew and userinfo
    later(accounts, 3601)
    assert who(c) == "1"                            # with the new renewal


@pytest.mark.parametrize("groups", [[], None])
def test_taking_access_away_ends_browsers_and_chat_apps(accounts, provider, groups):
    c = browser(accounts)
    sign_in(c, provider)
    token = accounts.give("access", 99999, person="1", connection="c1")
    if groups is None:
        del provider.people["sam"]
    else:
        provider.people["sam"] = groups
    later(accounts, 3601)
    assert who(c) is None and accounts.who_token(token) is None
    provider.people["sam"] = ["notes"]
    assert who(c) is None                           # until they sign in again
    sign_in(c, provider)
    assert who(c) == "1"


def test_a_lapsed_renewal_means_signing_in_again_but_keeps_chat_apps(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    token = accounts.give("access", 99999, person="1", connection="c1")
    provider.renewals.clear()
    later(accounts, 3601)
    assert who(c) is None and accounts.who_token(token) == "1"
    sign_in(c, provider)
    assert who(c) == "1"


def test_with_no_answer_people_carry_on_for_a_week(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    provider.down = True
    later(accounts, 6 * DAY)
    before = len(provider.calls)
    assert who(c) == who(c) == "1" and len(provider.calls) == before + 1    # not every time
    later(accounts, 2 * DAY)
    assert who(c) is None
    provider.down = False
    accounts.identity._retry.clear()
    assert who(c) == "1"


def test_a_check_about_someone_else_isnt_an_answer(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    provider.renewals = {k: "alex" for k in provider.renewals}
    later(accounts, 8 * DAY)
    assert who(c) is None


def test_chat_apps_are_checked_too(accounts, provider):
    from mcp.server.mcpserver import MCPServer
    sign_in(browser(accounts), provider)
    token = accounts.give("access", 99999, person="1", connection="c1")
    ask = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    headers = {"authorization": f"Bearer {token}", "accept": "application/json, text/event-stream"}
    with TestClient(McpRoute(Starlette(), server=MCPServer("n"), tokens=accounts), base_url=URL) as c:
        assert c.post("/mcp", json=ask, headers=headers).status_code == 200
        provider.people["sam"] = []
        later(accounts, 3601)
        assert c.post("/mcp", json=ask, headers=headers).status_code == 401


def test_someone_removed_here_needs_a_link_to_come_back(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    accounts.remove("sam")
    assert who(c) is None and "any more" in sign_in(c, provider).text
    accounts.arrive("https://other.test", "x", "sam", None, add=True)       # takes the name
    key = accounts.reset("#1").rpartition("/")[2]
    assert sign_in(c, provider, address=f"/login?join={key}").status_code == 303
    assert who(c) == "1" and accounts.name("1") == "sam 2"


# --- the pages ---

def test_signing_out_signs_out_there_too(accounts, provider):
    c = browser(accounts)
    sign_in(c, provider)
    r = c.get("/account")
    assert "Change your password there" in r.text and 'name="old"' not in r.text
    assert "form-action" not in r.headers["content-security-policy"]
    r = c.post("/account", data={"do": "sign-out"})
    assert r.headers["location"] == AT + "/logout" and who(c) is None


def test_a_password_cant_be_used_or_set(settings, provider):
    accounts, c = joined(settings)
    assert c.post("/login", data={"name": "sam", "password": "correct horse"}).status_code == 405
    assert c.post(urlsplit(accounts.reset("sam")).path, data={"password": "x" * 9}).status_code == 405
    assert c.post("/account", data={"do": "password", "old": "correct horse"}).status_code == 400


def test_links_and_codes_stay_out_of_the_access_log(accounts):
    browser(accounts).get("/")
    log = logging.getLogger("uvicorn.access")
    for path, shown in {"/login?join=KEY": "/login?***", "/login/back?code=KEY": "/login/back?***",
                        "/join/KEY": "/join/***", "/gym?id=7": "/gym?id=7"}.items():
        record = log.makeRecord("x", 20, "f", 1, "%s %s %s %s %s", ("ip", "GET", path, "1.1", 200), None)
        for f in log.filters:
            f.filter(record)
        assert shown in record.getMessage() and "KEY" not in record.getMessage()


# --- settings ---

def test_it_needs_all_its_settings_and_https(settings):
    settings.delenv("SIGN_IN_SECRET")
    with pytest.raises(RuntimeError, match="SIGN_IN_SECRET"):
        Accounts()
    settings.setenv("SIGN_IN_SECRET", "x")
    settings.setenv("SIGN_IN_AT", "http://login.test")
    with pytest.raises(RuntimeError, match="https"):
        Accounts()


def test_dev_mode_ignores_it_and_is_closed_once_someone_has_joined(settings, provider):
    accounts = Accounts(cookie_prefix="notes")
    sign_in(browser(accounts), provider)
    settings.setenv("PUBLIC_URL", "http://localhost:8000")
    settings.setenv("DEV_MODE", "1")
    settings.delenv("SIGN_IN_SECRET")
    accounts = Accounts()
    assert isinstance(accounts.identity, identity.OwnPasswords) and accounts.who("") is None
    settings.setenv("ACCOUNTS_DB", accounts_path(accounts) + "2")
    assert Accounts().who("") == "1"


def accounts_path(accounts):
    return accounts.run("PRAGMA database_list")[0][2]


# --- over the network ---

def test_it_keeps_its_secret_and_survives_nonsense():
    seen = []

    class Site(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.path, self.headers["authorization"]))
            body = self.rfile.read(int(self.headers["content-length"]))
            status, sent = {"/ok": (200, b'{"a": 1}'), "/no": (400, b'{"error": "x"}'),
                            "/moved": (302, b"{}"), "/html": (200, b"<p>"), "/list": (200, b"[]"),
                            "/broken": (502, b"{}")}[self.path]
            assert body == b"a=b+c"
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/ok")
            self.end_headers()
            self.wfile.write(sent)

        def log_message(self, *args):
            pass

    site = HTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    at = f"http://127.0.0.1:{site.server_port}"
    ask = lambda path: identity.call(at + path, form={"a": "b c"}, basic="pair")
    assert ask("/ok") == (200, {"a": 1}) and seen == [("/ok", "Basic pair")]
    assert ask("/no") == (400, {"error": "x"})
    assert ask("/moved")[0] == 302 and len(seen) == 3       # not followed
    for path in ("/html", "/list", "/broken"):
        with pytest.raises(identity.NoAnswer):
            ask(path)
    site.shutdown()
    site.server_close()
    with pytest.raises(identity.NoAnswer):
        ask("/ok")
