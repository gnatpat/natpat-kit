import hashlib
import hmac
import threading
import time

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route, WebSocketRoute
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from natpat_kit import OnePassword, PasswordGate, person

NGINX = {"x-forwarded-prefix": "/notes/", "x-forwarded-proto": "https"}
# What Chrome sends when a person opens an address, rather than a script fetching it.
OPENED = {**NGINX, "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


async def hello(request):
    return JSONResponse({"person": person(request)})


async def health(request):
    return PlainTextResponse("ok")


async def socket(ws):
    await ws.accept()
    await ws.send_text(person(ws))
    await ws.close()


def make_app(**options):
    options = {"login": OnePassword("APP_PASSWORD", cookie_prefix="notes"), "title": "Notes",
               "keep_params": {"d", "id"}, **options}
    return Starlette(
        routes=[Route("/", hello), Route("/gym", hello), Route("/api/x", hello),
                Route("/health", health), WebSocketRoute("/ws", socket)],
        middleware=[Middleware(PasswordGate, **options)])


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("APP_PASSWORD", "pw")
    monkeypatch.setattr("natpat_kit.login.FAILED_LOGIN_DELAY", 0)
    return TestClient(make_app(), base_url="https://testserver", follow_redirects=False)


def sign_in(client, password="pw", **form):
    return client.post("/login", data={"password": password, **form}, headers=NGINX)


def test_with_no_password_set_the_site_is_open():
    client = TestClient(make_app(), follow_redirects=False)
    assert client.get("/api/x").json() == {"person": "me"}
    assert client.get("/login").headers["location"] == "/"
    assert client.post("/login", data={"password": "x"}).headers["location"] == "/"


def test_a_password_that_goes_missing_does_not_open_a_server(client, monkeypatch):
    monkeypatch.delenv("DEV_MODE")
    monkeypatch.delenv("APP_PASSWORD")
    assert client.get("/api/x").status_code == 401


@pytest.mark.parametrize("path", ["/", "/gym", "/nope"])
def test_signed_out_an_address_opened_in_a_browser_shows_the_form(client, path):
    page = client.get(path, headers=OPENED)
    assert page.status_code == 401
    assert 'action="/notes/login"' in page.text and "<h1>Notes</h1>" in page.text


@pytest.mark.parametrize("accept", ["*/*", "application/json", "text/event-stream", "image/avif,*/*", ""])
def test_signed_out_what_a_page_fetches_is_a_plain_401(client, accept):
    r = client.get("/api/x", headers={"accept": accept})
    assert (r.status_code, r.json()) == (401, {"detail": "Password required."})


def test_signed_out_only_opening_an_address_shows_the_form(client):
    """After a POST there is no address to come back to."""
    assert client.post("/gym", headers=OPENED).json() == {"detail": "Password required."}


def test_health_is_open_so_a_deploy_can_be_checked(client):
    assert client.get("/health").text == "ok"


def test_the_right_password_signs_in_for_a_year(client):
    r = sign_in(client)
    assert (r.status_code, r.headers["location"]) == (303, "/notes/")
    cookie = r.headers["set-cookie"]
    for part in ("notes_auth=", "Path=/notes/", "HttpOnly", "Secure", "SameSite=lax",
                 "Max-Age=31536000"):
        assert part in cookie
    r = client.get("/api/x", headers={"cookie": cookie.split(";")[0]})
    assert r.json() == {"person": "me"}


def test_the_cookie_is_the_one_the_apps_already_issue(client):
    """So moving an app onto the kit signs nobody out."""
    value = hmac.new(b"pw", b"notes-session-v1", hashlib.sha256).hexdigest()
    assert client.get("/api/x", headers={"cookie": f"notes_auth={value}"}).status_code == 200


def test_changing_the_password_signs_everyone_out(client, monkeypatch):
    cookie = sign_in(client).headers["set-cookie"].split(";")[0]
    monkeypatch.setenv("APP_PASSWORD", "new")
    assert client.get("/api/x", headers={"cookie": cookie}).status_code == 401


@pytest.mark.parametrize("cookie", ["notes_auth=", "notes_auth=nope", "notes_auth=\u00e9", "x=y"])
def test_a_wrong_cookie_is_refused(client, cookie):
    r = client.get("/api/x", headers={"cookie": cookie.encode("latin-1")})
    assert r.status_code == 401


def test_a_plain_http_login_still_works_locally(client):
    r = client.post("/login", data={"password": "pw"})
    assert r.headers["location"] == "/" and "Secure" not in r.headers["set-cookie"]


@pytest.mark.parametrize("password", ["no", "", "pw ", "\u00e9"])
def test_a_wrong_password_shows_the_form_again(client, password):
    r = sign_in(client, password, next="/gym?id=7")
    assert r.status_code == 401 and "not right" in r.text and "set-cookie" not in r.headers
    assert 'value="/gym?id=7"' in r.text


def test_signing_in_returns_to_the_page_the_link_was_for(client):
    page = client.get("/gym?utm_source=chat&id=7", headers=OPENED).text
    assert 'name="next" value="/gym?id=7"' in page
    assert sign_in(client, next="/gym?id=7").headers["location"] == "/notes/gym?id=7"
    assert sign_in(client, next="/?d=a&d=b%26").headers["location"] == "/notes/?d=a&d=b%26"
    assert sign_in(client, next="/a/b.html").headers["location"] == "/notes/a/b.html"


@pytest.mark.parametrize("next", [
    "//evil.com", "https://evil.com", "https://evil.com?d=a", "/\\evil.com", "/a//b", "///evil.com",
    "evil.com?d=a", "", "/../docs/", "/a/..", "/./x", "/%2Fevil.com", "/a b", "\r\nx: y",
    "/\r\nx: y", "/a\n"])
def test_signing_in_never_leaves_the_app(client, next):
    r = sign_in(client, next=next)
    assert r.headers["location"] == "/notes/" and "x" not in r.headers


def test_what_a_link_holds_cannot_break_out_of_the_form(client):
    page = client.get("/", params={"d": '"><script>'}, headers=OPENED).text
    assert "<script>" not in page


@pytest.mark.parametrize("prefix", ["//evil.com/", "https://evil.com/", '/"><b>/', "/a//b/"])
def test_an_odd_prefix_is_ignored(client, prefix):
    page = client.get("/", headers={**OPENED, "x-forwarded-prefix": prefix}).text
    assert 'action="/login"' in page


def test_the_form_may_load_nothing_but_its_own_style(client):
    r = client.get("/", headers=OPENED)
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert r.headers["cache-control"] == "no-cache"


def test_login_page_when_signed_in_goes_to_the_app(client):
    assert client.get("/login").status_code == 200
    cookie = sign_in(client).headers["set-cookie"].split(";")[0]
    r = client.get("/login", headers={"cookie": cookie, **NGINX})
    assert (r.status_code, r.headers["location"]) == (303, "/notes/")
    assert client.put("/login").status_code == 405


def test_wrong_guesses_wait_their_turn(monkeypatch):
    """Three at once take three delays, not one."""
    monkeypatch.setenv("APP_PASSWORD", "pw")
    monkeypatch.setattr("natpat_kit.login.FAILED_LOGIN_DELAY", 0.15)
    with TestClient(make_app()) as client:
        guesses = [threading.Thread(target=sign_in, args=(client, "no")) for _ in range(3)]
        start = time.monotonic()
        for g in guesses:
            g.start()
        for g in guesses:
            g.join()
        assert time.monotonic() - start >= 0.45


def test_the_same_app_can_start_twice_and_still_queue_guesses(monkeypatch):
    monkeypatch.setenv("APP_PASSWORD", "pw")
    monkeypatch.setattr("natpat_kit.login.FAILED_LOGIN_DELAY", 0.05)
    app = make_app()
    for _ in range(2):
        seen = []
        with TestClient(app) as client:
            guesses = [threading.Thread(target=lambda: seen.append(
                sign_in(client, "no").status_code)) for _ in range(3)]
            for g in guesses:
                g.start()
            for g in guesses:
                g.join()
        assert seen == [401] * 3


def test_a_websocket_needs_the_cookie_too(client):
    with pytest.raises(WebSocketDisconnect) as e:
        with client.websocket_connect("/ws"):
            pass
    assert e.value.code == 1008
    cookie = sign_in(client).headers["set-cookie"].split(";")[0]
    with client.websocket_connect("/ws", headers={"cookie": cookie}) as ws:
        assert ws.receive_text() == "me"


class TwoPeople:
    """What an app with several people writes instead of OnePassword."""
    cookie_name = "two_auth"
    passwords = {"one": "ann", "two": "bob"}

    def sign_in(self, form):
        name = self.passwords.get(form.get("password", ""))
        return name and f"session-of-{name}"

    def who(self, cookie):
        name = cookie.removeprefix("session-of-")
        return name if name in self.passwords.values() else None


def test_an_app_can_bring_its_own_login():
    client = TestClient(make_app(login=TwoPeople()), base_url="https://testserver",
                        follow_redirects=False)
    assert client.get("/api/x").status_code == 401
    cookie = sign_in(client, "two").headers["set-cookie"].split(";")[0]
    assert client.get("/api/x", headers={"cookie": cookie}).json() == {"person": "bob"}


def test_asking_who_it_is_outside_the_gate_is_an_error(client):
    """Better than quietly opening somebody's data."""
    app = Starlette(routes=[Route("/", hello)])
    with pytest.raises(RuntimeError, match="PasswordGate or McpRoute"):
        TestClient(app).get("/")
