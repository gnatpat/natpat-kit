"""The sign-in page and the Account page of an app with accounts."""
from __future__ import annotations

import html
import logging
from collections.abc import Collection
from urllib.parse import urlsplit

from starlette.requests import HTTPConnection, Request
from starlette.responses import RedirectResponse, Response

from natpat_kit.accounts import AccountError, Accounts
from natpat_kit.identity import JOIN_PATH
from natpat_kit.login import LOGIN_PATH, PasswordGate, get_or_post_only
from natpat_kit.pages import error, page, public_prefix, read_form
from natpat_kit.people import person, with_person

ACCOUNT_PATH = "/account"
ALLOW_PATH = "/allow"


class AccountGate(PasswordGate):
    """Every path needs someone signed in, except those in `open`.

    Like PasswordGate, but each person signs in as themselves, in the way the
    settings say. It adds three pages: /account, which the app should link to,
    /join/<key> for a one-time link, and /allow, where a chat app asks to connect.
    """

    fields = """<label for="name">Name</label>
  <input id="name" name="name" autocomplete="username" autocapitalize="none" autofocus required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>"""
    wrong = "That name or password is not right."

    def __init__(self, app, *, accounts: Accounts, title: str, accent: str = "#0969da",
                 open: Collection[str] = ("/health",),
                 keep_params: Collection[str] = ()) -> None:
        super().__init__(app, login=accounts, title=title, accent=accent, open=open,
                         keep_params={*keep_params, "ask"})
        self.accounts = accounts
        logging.getLogger("uvicorn.access").addFilter(_hide_link)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            response = await self.accounts.identity.answer(self, Request(scope, receive))
            if response is not None:
                await response(scope, receive, send)
                return
        own = {ACCOUNT_PATH: self._account}
        if self.accounts.connector:
            own[ALLOW_PATH] = self._allow
        if scope["type"] == "http" and scope["path"] in own:
            who = await self._who(HTTPConnection(scope))
            if who is not None:
                answer = own[scope["path"]]
                response = await answer(Request(with_person(scope, who), receive))
                await response(scope, receive, send)
                return
        await super().__call__(scope, receive, send)    # which asks them to sign in

    async def _who(self, request: HTTPConnection) -> str | None:
        cookie = request.cookies.get(self.accounts.cookie_name, "")
        who = self.accounts.who(cookie)
        return who if who and await self.accounts.still_allowed(who) else None

    def _form(self, request: HTTPConnection, next_page: str, **how) -> Response:
        ask = self.accounts.identity.ask(self, request, next_page)
        if ask is None:
            return super()._form(request, next_page, **how)
        return page(self.title, self.accent, f"<h1>{html.escape(self.title)}</h1>{ask}",
                    status=how.get("status", 401))

    # --- the Account page ---

    async def _account(self, request: Request) -> Response:
        who, prefix = person(request), public_prefix(request)
        if request.method not in ("GET", "HEAD", "POST"):
            return get_or_post_only()
        problem, done, cookie = "", "", None
        if request.method == "POST":
            form = await read_form(request)
            action = form.get("do")
            if action == "sign-out":
                self.accounts.sign_out(request.cookies.get(self.accounts.cookie_name, ""))
                response = RedirectResponse(self.accounts.identity.signed_out() or prefix,
                                            status_code=303)
                response.delete_cookie(self.accounts.cookie_name, path=prefix)
                return response
            if action == "disconnect":
                self.accounts.disconnect(who, form.get("connection", ""))
                done = "Disconnected."
            elif action == "password":
                try:
                    cookie = await self.accounts.identity.change_password(self, who, form)
                    done = "Password changed. Your other browsers have been signed out."
                except AccountError as e:
                    problem = str(e)
        response = page(self.title, self.accent, self._account_page(who, prefix, problem, done),
                        status=400 if problem else 200,
                        leaves=self.accounts.identity.signed_out() is not None)
        if cookie:
            self.give_cookie(request, response, cookie)
        return response

    def _account_page(self, who: str, prefix: str, problem: str, done: str) -> str:
        me = self.accounts.person(who)
        out = [f"<h1>{html.escape(self.accounts.name(who))}</h1>",
               f'<p><a href="{html.escape(prefix)}">Back to {html.escape(self.title)}</a></p>',
               error(problem), f'<p class="done" role="status">{done}</p>' if done else ""]
        if self.accounts.connector:
            out.append("<h2>Chat apps</h2>")
            for c in self.accounts.connections(who):
                out.append(f"""<form method="post" class="row"><span>{html.escape(c.name)}</span>
<input type="hidden" name="connection" value="{html.escape(c.id)}">
<button class="quiet" name="do" value="disconnect">Disconnect</button></form>""")
            out.append("<p>To connect ChatGPT or Claude, add a custom connector there with this "
                       f"address:</p><p><code>{html.escape(self.accounts.public_url)}/mcp</code></p>")
        if me is None or not me.joined:
            out.append("<p>You are a local test user, because this app has no accounts and is "
                       "running in DEV_MODE. On a server it would ask you to sign in.</p>")
            return "\n".join(out)
        out.append(self.accounts.identity.account(who))
        out.append("""<form method="post"><button class="quiet" name="do" value="sign-out">Sign out</button></form>""")
        return "\n".join(out)

    # --- a chat app asking to connect ---

    async def _allow(self, request: Request) -> Response:
        from natpat_kit.oauth import answer, question

        form = await read_form(request) if request.method == "POST" else {}
        ask = form.get("ask") or request.query_params.get("ask", "")
        asked = question(self.accounts, ask)
        if asked and request.method == "POST" and form.get("do") in ("allow", "refuse"):
            back = answer(self.accounts, ask, person(request) if form["do"] == "allow" else None)
            if back:
                return RedirectResponse(back, status_code=303)
            asked = None
        if not asked:
            return page(self.title, self.accent, "<h1>This has run out</h1>"
                        "<p>Start again from the chat app.</p>", status=400)
        name = html.escape(asked.data["name"])
        site = html.escape(urlsplit(asked.data["params"]["redirect_uri"]).hostname or "")
        title, me = html.escape(self.title), html.escape(self.accounts.name(person(request)))
        # Its name is only what it says it is. Where the browser goes next is checked.
        return page(self.title, self.accent, f"""
<form method="post" action="{html.escape(public_prefix(request) + ALLOW_PATH[1:])}">
  <h1>Let {name} use {title}?</h1>
  <p>It will be able to see and change what you ({me}) have in {title}. You will go back to
  <b>{site}</b>.</p>
  <input type="hidden" name="ask" value="{html.escape(ask)}">
  <button name="do" value="allow">Allow</button>
  <button name="do" value="refuse" class="quiet">Don't allow</button>
</form>""", leaves=True)


class _HideLink(logging.Filter):
    """uvicorn's access log writes every address, and so every one-time link, and
    the codes a sign-in somewhere else comes back with."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5:
            path, asks, _ = str(args[2]).partition("?")
            if path.startswith(JOIN_PATH):
                path, asks = JOIN_PATH + "***", ""
            elif not (asks and path.startswith(LOGIN_PATH)):
                return True
            record.args = (*args[:2], path + ("?***" if asks else ""), *args[3:])
        return True


_hide_link = _HideLink()
