from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from natpat_kit import STRICT_CSP, OnePassword, PageHeaders, PasswordGate


async def page(request):
    return PlainTextResponse("page")


async def picture(request):
    return PlainTextResponse("picture", headers={
        "Cache-Control": "immutable", "Content-Security-Policy": "sandbox"})


def make_client(**options):
    return TestClient(Starlette(routes=[Route("/", page), Route("/picture", picture)], middleware=[
        Middleware(PageHeaders, **options),
        Middleware(PasswordGate, login=OnePassword("APP_PASSWORD", cookie_prefix="n"), title="N")]))


def test_a_browser_checks_for_a_new_version_every_time():
    headers = make_client().get("/").headers
    assert headers["cache-control"] == "no-cache"
    assert headers["content-security-policy"] == STRICT_CSP
    assert headers["x-content-type-options"] == "nosniff"
    assert make_client().get("/missing").headers["cache-control"] == "no-cache"


def test_a_response_that_sets_its_own_keeps_them():
    headers = make_client().get("/picture").headers
    assert headers["cache-control"] == "immutable"
    assert headers["content-security-policy"] == "sandbox"


def test_the_policy_is_the_apps_choice():
    assert make_client(csp="default-src *").get("/").headers["content-security-policy"] == "default-src *"
    assert "content-security-policy" not in make_client(csp=None).get("/").headers


def test_the_login_form_keeps_its_own_policy(monkeypatch):
    """The strict one would block the form's inline style."""
    monkeypatch.setenv("APP_PASSWORD", "pw")
    form = make_client().get("/", headers={"accept": "text/html"})
    assert "style-src 'unsafe-inline'" in form.headers["content-security-policy"]
