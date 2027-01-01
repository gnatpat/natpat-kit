"""The password page in front of an app."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import re
from collections.abc import Collection, Mapping
from typing import Protocol
from urllib.parse import parse_qsl, urlencode

from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.websockets import WebSocketClose

from natpat_kit.pages import error, page, public_prefix, read_form
from natpat_kit.people import ME, with_person
from natpat_kit.secrets import dev_mode, require_secrets, secret

LOGIN_PATH = "/login"
COOKIE_MAX_AGE = 365 * 24 * 60 * 60
# A wrong password waits this long, and passwords are checked one at a time, so
# guessing is slow however many are sent at once.
FAILED_LOGIN_DELAY = 1.0
# A page to come back to after signing in. It has no empty part, as "//other.com"
# is another site.
_PAGE = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")


def get_or_post_only() -> Response:
    return JSONResponse({"detail": "GET or POST only."}, status_code=405,
                        headers={"Allow": "GET, POST"})


def get_only() -> Response:
    return JSONResponse({"detail": "GET only."}, status_code=405, headers={"Allow": "GET"})


class Login(Protocol):
    """How PasswordGate checks who someone is."""

    cookie_name: str

    def sign_in(self, form: Mapping[str, str]) -> str | None:
        """The cookie to give whoever sent this form, or None to refuse."""

    def who(self, cookie: str) -> str | None:
        """The person this cookie belongs to, or None. The cookie is "" when
        there isn't one: answering that with a person leaves the site open."""


class OnePassword:
    """One password, in an environment variable. Refuses to start
    without it, except in DEV_MODE, where no password means the site is open.

    cookie_prefix="docs" makes a cookie called docs_auth. Give each app its own,
    so their cookies can't be mixed up. Changing it signs everyone out."""

    def __init__(self, env: str, *, cookie_prefix: str) -> None:
        self.env = env
        self.cookie_name = f"{cookie_prefix}_auth"
        self._salt = f"{cookie_prefix}-session-v1".encode()
        require_secrets(env)

    def _cookie(self, password: str) -> str:
        """Made from the password, so changing it signs every browser out."""
        return hmac.new(password.encode(), self._salt, hashlib.sha256).hexdigest()

    def sign_in(self, form: Mapping[str, str]) -> str | None:
        password = secret(self.env)
        right = hmac.compare_digest(form.get("password", "").encode(), password.encode())
        return self._cookie(password) if password and right else None

    def who(self, cookie: str) -> str | None:
        password = secret(self.env)
        if not password:
            return ME if dev_mode() else None
        right = hmac.compare_digest(cookie.encode(), self._cookie(password).encode())
        return ME if right else None


class PasswordGate:
    """Every path needs the password, except those in `open`. Signed out, an
    address opened in a browser shows the login form, and anything a page
    fetches gets a plain 401.

    login        checks the password and the cookie, such as OnePassword
    title        the app's name, on the login page
    accent       the colour of its button
    open         paths that never need a password
    keep_params  signing in returns to the address that was opened. These are
                 the parts after its "?" to keep: {"d"} keeps ?d=abc. Others are
                 dropped, as chat apps add their own to links
    """

    fields = """<label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password"
         autofocus required>"""
    wrong = "That password is not right."

    def __init__(self, app, *, login: Login, title: str, accent: str = "#0969da",
                 open: Collection[str] = ("/health",),
                 keep_params: Collection[str] = ()) -> None:
        self.app, self.login = app, login
        self.title, self.accent = title, accent
        self.open, self.keep_params = set(open), set(keep_params)
        self.one_at_a_time = asyncio.Lock()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            self.one_at_a_time = asyncio.Lock()    # one belongs to one event loop
        if scope["type"] not in ("http", "websocket") or scope["path"] in self.open:
            await self.app(scope, receive, send)
            return
        response: Response | WebSocketClose
        if scope["type"] == "http" and scope["path"] == LOGIN_PATH:
            response = await self.password_login(Request(scope, receive))
            await response(scope, receive, send)
            return
        request = HTTPConnection(scope)
        who = await self._who(request)
        if who is not None:
            await self.app(with_person(scope, who), receive, send)
            return
        if scope["type"] == "websocket":
            response = WebSocketClose(code=1008, reason="Password required.")
        elif scope["method"] == "GET" and "text/html" in request.headers.get("accept", ""):
            # Only a browser opening an address asks for a page by name.
            response = self._form(request, self.page_in_app(f"{scope['path']}?{request.url.query}"))
        else:
            response = JSONResponse({"detail": "Password required."}, status_code=401)
        await response(scope, receive, send)

    async def _who(self, request: HTTPConnection) -> str | None:
        return self.login.who(request.cookies.get(self.login.cookie_name, ""))

    def page_in_app(self, address: str) -> str:
        """The page an address names, such as "/gym?id=7", or "/". It comes from
        the form, so only a plain path will do, which can't leave the app."""
        path, _, query = address.partition("?")
        if not _PAGE.fullmatch(path) or {".", ".."} & set(path.split("/")):
            return "/"
        kept = [(k, v) for k, v in parse_qsl(query) if k in self.keep_params]
        return f"{path}?{urlencode(kept)}" if kept else path

    def _public_page(self, page: str, request: HTTPConnection) -> str:
        return public_prefix(request) + page[1:]

    async def password_login(self, request: Request) -> Response:
        prefix = public_prefix(request)
        if request.method in ("GET", "HEAD"):
            if await self._who(request) is not None:
                return RedirectResponse(prefix, status_code=303)
            return self._form(request, "/", status=200)
        if request.method != "POST":
            return get_or_post_only()
        form = await read_form(request)
        next_page = self.page_in_app(form.get("next", "/"))
        response = RedirectResponse(self._public_page(next_page, request), status_code=303)
        if self.login.who("") is not None:      # open: there is nothing to sign in to
            return response
        async with self.one_at_a_time:
            cookie = await asyncio.to_thread(self.login.sign_in, form)
            if cookie is None:
                await asyncio.sleep(FAILED_LOGIN_DELAY)
                return self._form(request, next_page, problem=self.wrong)
        self.give_cookie(request, response, cookie)
        return response

    def give_cookie(self, request: HTTPConnection, response: Response, cookie: str) -> None:
        response.set_cookie(self.login.cookie_name, cookie, max_age=COOKIE_MAX_AGE,
                            path=public_prefix(request), httponly=True, samesite="lax",
                            secure=request.headers.get("x-forwarded-proto") == "https")

    def _form(self, request: HTTPConnection, next_page: str, *, problem: str = "",
              status: int = 401) -> Response:
        return page(self.title, self.accent, f"""
<form method="post" action="{html.escape(public_prefix(request) + LOGIN_PATH[1:])}">
  <h1>{html.escape(self.title)}</h1>
  {error(problem)}
  <input type="hidden" name="next" value="{html.escape(next_page)}">
  {self.fields}
  <button type="submit">Sign in</button>
</form>""", status=status)
