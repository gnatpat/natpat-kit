import re

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from natpat_kit import AccountGate, Accounts, person
from natpat_kit import accounts as module

URL = "https://example.test/notes"
NGINX = {"x-forwarded-prefix": "/notes/", "x-forwarded-proto": "https", "accept": "text/html"}
PW = "correct horse"


async def hello(request):
    return JSONResponse({"person": person(request)})


async def health(request):
    return PlainTextResponse("ok")


@pytest.fixture
def accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "_N", 2)
    monkeypatch.setattr(module, "_NOBODY", "scrypt$2$8$5$00$00")
    monkeypatch.setattr("natpat_kit.login.FAILED_LOGIN_DELAY", 0)
    monkeypatch.delenv("DEV_MODE")
    return Accounts(str(tmp_path / "a.db"), cookie_prefix="notes", public_url=URL)


def browser(accounts):
    app = Starlette(routes=[Route("/", hello), Route("/gym", hello), Route("/health", health)],
                    middleware=[Middleware(AccountGate, accounts=accounts, title="Notes <x>",
                                           keep_params={"id"})])
    # The test client has no nginx to add the prefix, so the cookie's path is "/".
    headers = {k: v for k, v in NGINX.items() if k != "x-forwarded-prefix"}
    return TestClient(app, base_url="https://example.test", follow_redirects=False, headers=headers)


@pytest.fixture
def c(accounts):
    return browser(accounts)


def link(url):
    return url.removeprefix(URL)


def join(c, accounts, name="Sam", **form):
    form = {"name": name, "password": PW, "again": PW, **form}
    return c.post(link(accounts.invite()), data=form)


def test_signed_out_everything_but_health_needs_a_sign_in(c):
    for path in ("/", "/gym", "/account", "/allow", "/nope"):
        r = c.get(path)
        assert r.status_code == 401 and 'name="name"' in r.text and 'name="password"' in r.text
    assert c.get("/", headers={"accept": "*/*"}).json() == {"detail": "Password required."}
    assert c.post("/account", data={"do": "sign-out"}).status_code == 401
    assert c.get("/health").text == "ok"


def test_joining_signs_you_in(c, accounts):
    url = link(accounts.invite("Sam"))
    assert 'value="Sam"' in c.get(url).text
    assert c.get(url).status_code == 200                # a preview doesn't use it up
    r = c.post(url, data={"name": "Sam", "password": PW, "again": PW}, headers=NGINX)
    assert r.status_code == 303 and r.headers["location"] == "/notes/"
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("notes_session=")
    for part in ("HttpOnly", "Path=/notes/", "SameSite=lax", "Secure"):
        assert part in cookie
    assert browser(accounts).get(url).status_code == 404


def test_a_problem_with_a_join_is_shown_and_can_be_put_right(c, accounts):
    url = link(accounts.invite())
    r = c.post(url, data={"name": '"><b>', "password": PW, "again": "different"})
    assert r.status_code == 400 and "not the same" in r.text and '"><b>' not in r.text
    assert "at least 8" in c.post(url, data={"name": "Sam", "password": "x", "again": "x"}).text
    assert c.post(url, data={"name": "Sam", "password": PW, "again": PW}).status_code == 303
    assert c.get("/").json() == {"person": "1"}


def test_signing_in_returns_to_the_page_that_was_opened(c, accounts):
    join(c, accounts)
    c.cookies.clear()
    assert 'value="/gym?id=7"' in c.get("/gym?id=7&utm=x").text
    r = c.post("/login", data={"name": "sam", "password": PW, "next": "/gym?id=7"})
    assert r.headers["location"] == "/gym?id=7"
    assert c.get("/gym").json() == {"person": "1"}
    assert "name or password" in c.post("/login", data={"name": "sam", "password": "no"}).text


def test_a_reset_link_shows_whose_it_is_and_only_asks_for_a_password(c, accounts):
    join(c, accounts)
    page = c.get(link(accounts.reset("Sam"))).text
    assert "Choose a new password" in page and re.search(r'value="Sam"[^>]*readonly', page)


def test_the_account_page_changes_your_password_and_keeps_you_signed_in(c, accounts):
    join(c, accounts)
    other = browser(accounts)
    other.post("/login", data={"name": "Sam", "password": PW})
    new = {"do": "password", "password": "a new password", "again": "a new password"}
    assert "current password" in c.post("/account", data={**new, "old": "wrong"}).text
    assert "not the same" in c.post("/account", data={**new, "old": PW, "again": "x"}).text
    assert "Password changed" in c.post("/account", data={**new, "old": PW}).text
    assert c.get("/").json() == {"person": "1"}
    assert other.get("/").status_code == 401


def test_signing_out_ends_the_session_and_not_only_the_cookie(c, accounts):
    join(c, accounts)
    kept = c.cookies["notes_session"]
    r = c.post("/account", data={"do": "sign-out"})
    assert r.status_code == 303 and "notes_session" not in c.cookies
    assert c.get("/", headers={"cookie": f"notes_session={kept}"}).status_code == 401


def test_the_account_page_mentions_chat_apps_only_if_the_app_has_a_connector(c, accounts):
    join(c, accounts)
    assert "Chat apps" not in c.get("/account").text
    accounts.connector = True
    assert f"{URL}/mcp" in c.get("/account").text


def test_the_kits_pages_can_load_nothing_and_say_no_more_than_they_should(c, accounts):
    for path in ("/", link(accounts.invite())):
        headers = c.get(path).headers
        assert "default-src 'none'" in headers["content-security-policy"]
        assert "form-action 'self'" in headers["content-security-policy"]
        assert headers["referrer-policy"] == "no-referrer"      # the link is in the address


def test_a_laptop_says_so_on_the_account_page(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("DEV_MODE", "1")
    c = browser(Accounts(str(tmp_path / "a.db"), public_url="http://localhost:8000"))
    assert "local test user" in caplog.text
    assert c.get("/").json() == {"person": "1"}
    page = c.get("/account").text
    assert "local test user" in page and "Change password" not in page


def test_the_access_log_hides_a_one_time_link(c, caplog):
    import logging
    caplog.set_level(logging.INFO, "uvicorn.access")
    logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "1.2.3.4", "GET",
                                             "/join/s3cret", "1.1", 200)
    assert "s3cret" not in caplog.text and "/join/***" in caplog.text
