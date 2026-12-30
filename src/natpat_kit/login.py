"""The password page in front of an app."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import re
from collections.abc import Collection, Mapping
from typing import Protocol
from urllib.parse import parse_qs, parse_qsl, urlencode

from starlette.requests import HTTPConnection, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.websockets import WebSocketClose

from natpat_kit.people import ME, with_person
from natpat_kit.secrets import require_secrets, secret

LOGIN_PATH = "/login"
COOKIE_MAX_AGE = 365 * 24 * 60 * 60
# A wrong password waits this long, and passwords are checked one at a time, so
# guessing is slow however many are sent at once.
FAILED_LOGIN_DELAY = 1.0
# The form's own style is inline; it needs nothing else.
LOGIN_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; "
             "base-uri 'none'; frame-ancestors 'none'")
# nginx sends the app's public path, such as "/docs/". It ends up in the form,
# the cookie and redirects, so only a plain path will do.
_PREFIX = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*")


class Login(Protocol):
    """How PasswordGate checks who someone is. Write your own for an app with
    several people."""

    cookie_name: str

    def sign_in(self, form: Mapping[str, str]) -> str | None:
        """The cookie to give whoever sent this form, or None to refuse."""

    def who(self, cookie: str) -> str | None:
        """The person this cookie belongs to, or None. The cookie is "" when
        there isn't one: answering that with a person leaves the site open."""


class OnePassword:
    """One password, in an environment variable. Refuses to start on the server
    without it; anywhere else, no password means the site is open."""

    def __init__(self, env: str, *, app: str) -> None:
        self.env = env
        # Changing either of these signs everyone out.
        self.cookie_name = f"{app}_auth"
        self._salt = f"{app}-session-v1".encode()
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
            return ME
        right = hmac.compare_digest(cookie.encode(), self._cookie(password).encode())
        return ME if right else None


class PasswordGate:
    """Lets a request through once its cookie says who it is from.

    login   checks the password and the cookie, such as OnePassword
    title   the app's name, on the login page
    accent  the colour of its button
    pages   paths a person opens. Signed out, they show the login page;
            anything else gets a 401
    open    paths that never need a password
    keep    the parts of a page's address (?d=...) to come back to after
            signing in. Others are dropped, as chat apps add their own to links
    """

    def __init__(self, app, *, login: Login, title: str, accent: str = "#0969da",
                 pages: Collection[str] = ("/",), open: Collection[str] = ("/health",),
                 keep: Collection[str] = ()) -> None:
        self.app, self.login = app, login
        self.title, self.accent = title, accent
        self.pages, self.open, self.keep = set(pages), set(open), set(keep)
        self._one_at_a_time = asyncio.Lock()

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            self._one_at_a_time = asyncio.Lock()    # one belongs to one event loop
        if scope["type"] not in ("http", "websocket") or scope["path"] in self.open:
            await self.app(scope, receive, send)
            return
        response: Response | WebSocketClose
        if scope["type"] == "http" and scope["path"] == LOGIN_PATH:
            response = await self._login(Request(scope, receive))
            await response(scope, receive, send)
            return
        request = HTTPConnection(scope)
        who = self._who(request)
        if who is not None:
            await self.app(with_person(scope, who), receive, send)
            return
        if scope["type"] == "websocket":
            response = WebSocketClose(code=1008, reason="Password required.")
        elif scope["path"] in self.pages:
            response = self._form(request, self._page(f"{scope['path']}?{request.url.query}"))
        else:
            response = JSONResponse({"detail": "Password required."}, status_code=401)
        await response(scope, receive, send)

    def _who(self, request: HTTPConnection) -> str | None:
        return self.login.who(request.cookies.get(self.login.cookie_name, ""))

    def _page(self, address: str) -> str:
        """The page an address names, such as "/gym?id=7", or "/". It comes from
        the form, so it is put together again from what the app allows, and can't
        lead to another site."""
        path, _, query = address.partition("?")
        if path not in self.pages:
            return "/"
        kept = [(k, v) for k, v in parse_qsl(query) if k in self.keep]
        return f"{path}?{urlencode(kept)}" if kept else path

    async def _login(self, request: Request) -> Response:
        prefix = _public_prefix(request)
        if request.method in ("GET", "HEAD"):
            if self._who(request) is not None:
                return RedirectResponse(prefix, status_code=303)
            return self._form(request, "/", status=200)
        if request.method != "POST":
            return JSONResponse({"detail": "GET or POST only."}, status_code=405,
                                headers={"Allow": "GET, POST"})
        sent = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        form = {name: values[0] for name, values in sent.items()}
        page = self._page(form.get("next", "/"))
        response = RedirectResponse(prefix + page[1:], status_code=303)
        if self.login.who("") is not None:      # open: there is nothing to sign in to
            return response
        async with self._one_at_a_time:
            cookie = self.login.sign_in(form)
            if cookie is None:
                await asyncio.sleep(FAILED_LOGIN_DELAY)
                return self._form(request, page, error="That password is not right.")
        response.set_cookie(self.login.cookie_name, cookie, max_age=COOKIE_MAX_AGE, path=prefix,
                            httponly=True, samesite="lax",
                            secure=request.headers.get("x-forwarded-proto") == "https")
        return response

    def _form(self, request: HTTPConnection, page: str, *, error: str = "",
              status: int = 401) -> Response:
        return HTMLResponse(
            _FORM.format(title=html.escape(self.title), accent=self.accent,
                         action=html.escape(_public_prefix(request) + LOGIN_PATH[1:]),
                         next=html.escape(page),
                         error=f'<p class="error" role="alert">{error}</p>' if error else ""),
            status_code=status,
            headers={"Content-Security-Policy": LOGIN_CSP, "Cache-Control": "no-cache"})


def _public_prefix(request: HTTPConnection) -> str:
    raw = request.headers.get("x-forwarded-prefix") or "/"
    raw = raw if raw.endswith("/") else raw + "/"
    return raw if _PREFIX.fullmatch(raw) else "/"


_FORM = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title}</title>
    <style>
      :root {{ color-scheme: light dark; }}
      body {{ margin: 0; min-height: 100vh; display: grid; place-items: center;
        background: light-dark(#f6f7f8, #16181b); color: light-dark(#1f2328, #e6e8eb);
        font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }}
      form {{ width: min(320px, calc(100vw - 32px)); box-sizing: border-box; padding: 24px;
        background: light-dark(#fff, #1e2125); border: 1px solid light-dark(#d9dde2, #33383e);
        border-radius: 10px; }}
      h1 {{ margin: 0 0 16px; font-size: 18px; }}
      label {{ display: block; margin-bottom: 6px; font-size: 14px; }}
      input, button {{ box-sizing: border-box; width: 100%; font: inherit; border-radius: 6px; }}
      input {{ padding: 10px 12px; margin-bottom: 12px;
        border: 1px solid light-dark(#c3c9d0, #4a5058); background: transparent; color: inherit; }}
      button {{ padding: 10px; border: 0; cursor: pointer; background: {accent}; color: #fff;
        font-weight: 600; }}
      .error {{ margin: 0 0 12px; color: light-dark(#b42318, #ff8a7a); font-size: 14px; }}
    </style>
  </head>
  <body>
    <form method="post" action="{action}">
      <h1>{title}</h1>
      {error}
      <input type="hidden" name="next" value="{next}">
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password"
             autofocus required>
      <button type="submit">Sign in</button>
    </form>
  </body>
</html>
"""
