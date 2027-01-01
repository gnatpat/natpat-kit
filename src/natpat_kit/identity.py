"""How people prove who they are: with a password the app keeps, or by signing in
somewhere else. Accounts picks one from the settings, and asks it."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import logging
import secrets
import threading
import time
from typing import TYPE_CHECKING, Protocol
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request as Call, build_opener

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from natpat_kit import login
from natpat_kit.accounts import MIN_PASSWORD, AccountError
from natpat_kit.pages import error, page, public_prefix, read_form
from natpat_kit.secrets import secret

if TYPE_CHECKING:
    from natpat_kit.accounts import Accounts
    from natpat_kit.gate import AccountGate

logger = logging.getLogger("natpat_kit")

JOIN_PATH = "/join/"
BACK_PATH = "/login/back"
LEAVING_SECONDS = 10 * 60
# How often to ask whether someone may still use the app, and how long to carry on
# when there is no answer.
CHECK_SECONDS = 60 * 60
UNANSWERED_SECONDS = 7 * 24 * 60 * 60
RETRY_SECONDS = 60
TIMEOUT_SECONDS = 5
MAX_ANSWER = 1_000_000


class Identity(Protocol):
    async def answer(self, gate: AccountGate, request: Request) -> Response | None:
        """/login, what is under it, and one-time links. None if it isn't a page here."""

    def ask(self, gate: AccountGate, request: Request, next_page: str) -> str | None:
        """What a signed-out page shows, as HTML. None for the name and password form."""

    def account(self, person: str) -> str:
        """What the Account page says about signing in, as HTML."""

    async def change_password(self, gate: AccountGate, person: str, form: dict[str, str]) -> str:
        """The new cookie. AccountError if that isn't done here."""

    def signed_out(self) -> str | None:
        """Where a browser goes after signing out. None for the app."""

    async def still_allowed(self, person: str) -> bool:
        """Asked about everyone with a good cookie or token, on every request."""


def from_settings(accounts: Accounts) -> Identity:
    at = secret("SIGN_IN_AT")
    if not at or accounts.dev:
        return OwnPasswords(accounts)
    return Elsewhere(accounts, at, group=secret("SIGN_IN_GROUP"),
                     adds_people=secret("SIGN_IN_ADDS_PEOPLE") == "1",
                     signed_out_at=secret("SIGN_OUT_AT"))


class OwnPasswords:
    """A name and password, kept scrambled in the app's own file."""

    def __init__(self, accounts: Accounts) -> None:
        self.accounts = accounts

    async def still_allowed(self, person: str) -> bool:
        return True

    def ask(self, gate, request, next_page) -> str | None:
        return None

    def signed_out(self) -> str | None:
        return None

    async def answer(self, gate: AccountGate, request: Request) -> Response | None:
        path = request.scope["path"]
        if path == login.LOGIN_PATH:
            return await gate.password_login(request)
        return await self._join(gate, request) if path.startswith(JOIN_PATH) else None

    async def _join(self, gate: AccountGate, request: Request) -> Response:
        key = request.scope["path"].rpartition("/")[2]
        # Looking doesn't use it up: messaging apps open links to preview them.
        who = self.accounts.joining(key)
        if who is None:
            return _link_is_over(gate)
        problem, form = "", {}
        if request.method == "POST":
            form = await read_form(request)
            try:
                if form.get("password") != form.get("again"):
                    raise AccountError("The two passwords are not the same.")
                cookie = await asyncio.to_thread(self.accounts.join, key, form.get("name", ""),
                                                 form.get("password", ""))
            except AccountError as e:
                problem = str(e)
            else:
                response = RedirectResponse(public_prefix(request), status_code=303)
                if cookie is not None:
                    gate.give_cookie(request, response, cookie)
                return response
        name = html.escape(form.get("name") or who.name or "", quote=True)
        # Read-only rather than hidden, so a password manager saves it too.
        fixed = "readonly" if who.keeps_name else "autofocus required"
        heading = "Choose a new password" if who.joined else f"Join {html.escape(gate.title)}"
        return page(gate.title, gate.accent, f"""
<form method="post">
  <h1>{heading}</h1>
  {error(problem)}
  <label for="name">Name</label>
  <input id="name" name="name" value="{name}" autocomplete="username" autocapitalize="none" {fixed}>
  {_new_password("Password")}
  <button type="submit">{"Save" if who.joined else "Join"}</button>
</form>""", status=400 if problem else 200)

    def account(self, person: str) -> str:
        me = self.accounts.person(person)
        name = html.escape(me and me.name or "")
        return f"""<h2>Change password</h2>
<form method="post">
  <input type="hidden" name="username" value="{name}" autocomplete="username">
  <label for="old">Current password</label>
  <input id="old" name="old" type="password" autocomplete="current-password" required>
  {_new_password("New password")}
  <button name="do" value="password">Change password</button>
</form>"""

    async def change_password(self, gate: AccountGate, person: str, form: dict[str, str]) -> str:
        if form.get("password") != form.get("again"):
            raise AccountError("The two new passwords are not the same.")
        # Queued with the sign-in page's guesses, as this could be used to guess too.
        async with gate.one_at_a_time:
            try:
                return await asyncio.to_thread(self.accounts.change_password, person,
                                               form.get("old", ""), form.get("password", ""))
            except AccountError:
                await asyncio.sleep(login.FAILED_LOGIN_DELAY)
                raise


class Refused(Exception):
    """Why someone wasn't let in. The message is shown to them."""


class NoAnswer(Exception):
    """The provider didn't answer, or not with anything that makes sense. The
    message is for the log."""


class Elsewhere:
    """Signing in at an OpenID Connect provider. The app keeps its own people, and
    which login each of them uses.

    at             the provider's address, exactly as it gives it ("issuer")
    group          only people the provider says are in this group
    adds_people    someone new becomes a person here when they first arrive. For a
                   provider that decides who may use this app. Otherwise only people
                   with a one-time link get in
    signed_out_at  where to go after signing out, to sign out there as well
    """

    def __init__(self, accounts: Accounts, at: str, *, id: str | None = None,
                 secret_value: str | None = None, group: str = "", adds_people: bool = False,
                 signed_out_at: str = "") -> None:
        self.accounts, self.at = accounts, at
        self.id = id or secret("SIGN_IN_ID")
        self._secret = secret_value or secret("SIGN_IN_SECRET")
        if not (self.id and self._secret):
            raise RuntimeError("refusing to start: SIGN_IN_AT also needs SIGN_IN_ID and "
                               "SIGN_IN_SECRET")
        _check_address(at)
        self.group, self.adds_people = group, adds_people
        self.signed_out_at = signed_out_at
        self.name = urlsplit(at).hostname or at
        self.back = accounts.public_url + BACK_PATH
        self.cookie_name = f"{accounts.cookie_name}_leaving"
        self._found: tuple[float, dict] | None = None
        self._lock = threading.Lock()
        self._checking: dict[str, threading.Lock] = {}
        self._retry: dict[str, float] = {}

    # --- pages ---

    def ask(self, gate, request, next_page) -> str | None:
        return self._button(request, {"next": next_page})

    def _button(self, request: Request, params: dict[str, str]) -> str:
        link = public_prefix(request) + login.LOGIN_PATH[1:] + "?" + urlencode(params)
        return (f'<p><a class="button" href="{html.escape(link)}">'
                f"Sign in with {html.escape(self.name)}</a></p>")

    def account(self, person: str) -> str:
        where = f'<a href="{html.escape(self.at)}">{html.escape(self.name)}</a>'
        return f"<h2>Signing in</h2><p>You sign in with {where}. Change your password there.</p>"

    async def change_password(self, gate, person, form) -> str:
        raise AccountError(f"Change your password at {self.name}.")

    def signed_out(self) -> str | None:
        return self.signed_out_at or None

    async def answer(self, gate: AccountGate, request: Request) -> Response | None:
        path = request.scope["path"]
        if path not in (login.LOGIN_PATH, BACK_PATH) and not path.startswith(JOIN_PATH):
            return None
        if request.method not in ("GET", "HEAD"):
            return login.get_only()
        if path.startswith(JOIN_PATH):
            return self._join(gate, request)
        try:
            if path == login.LOGIN_PATH:
                return await self._leave(gate, request)
            return await self._arrive(gate, request)
        except Refused as e:
            return self._problem(gate, request, str(e), 403)
        except NoAnswer as e:
            logger.warning("nobody could sign in with %s: %s", self.name, e)
            return self._problem(gate, request, f"{self.name} isn't answering properly. "
                                                "Try again in a minute.", 503)

    def _problem(self, gate: AccountGate, request: Request, message: str, status: int) -> Response:
        response = page(gate.title, gate.accent, f"<h1>{html.escape(gate.title)}</h1>"
                        + error(message) + self._button(request, {"next": "/"}), status=status)
        response.delete_cookie(self.cookie_name, path=public_prefix(request))
        return response

    def _join(self, gate: AccountGate, request: Request) -> Response:
        key = request.scope["path"].rpartition("/")[2]
        who = self.accounts.joining(key)
        if who is None:
            return _link_is_over(gate)
        title = html.escape(gate.title)
        heading = (f"Welcome back, {html.escape(who.name)}" if who.joined and who.name
                   else f"Join {title}")
        return page(gate.title, gate.accent, f"<h1>{heading}</h1><p>From now on, whoever signs in "
                    f"with this link is this person in {title}.</p>"
                    + self._button(request, {"join": key}))

    async def _leave(self, gate: AccountGate, request: Request) -> Response:
        key = request.query_params.get("join", "")
        here = self.accounts.who(request.cookies.get(self.accounts.cookie_name, ""))
        if here and not key and self.accounts.login_of(here) and await self.still_allowed(here):
            return RedirectResponse(public_prefix(request), status_code=303)
        next_page = gate.page_in_app(request.query_params.get("next", "/"))
        return await self._go(request, key, next_page, renewal=False)

    async def _go(self, request: Request, key: str, next_page: str, *, renewal: bool) -> Response:
        """Off to the provider. What is needed on the way back is in a cookie, and the
        rest is made from it, so nothing is stored for people who never return.

        renewal  ask for one, which a provider may only give once the person agrees"""
        found = await asyncio.to_thread(self._provider)
        trip = secrets.token_urlsafe(32)
        scopes = ["openid", "profile", *(["groups"] if self.group else []),
                  *(["offline_access"] if renewal else [])]
        address = found["authorization_endpoint"]
        response = RedirectResponse(address + ("&" if "?" in address else "?") + urlencode({
            "response_type": "code", "client_id": self.id, "redirect_uri": self.back,
            "scope": " ".join(scopes), "state": _made(trip, "state"),
            "nonce": _made(trip, "nonce"), "code_challenge_method": "S256",
            "code_challenge": _sha(_made(trip, "verifier"))}), status_code=303,
            headers={"Cache-Control": "no-store"})
        value = ".".join((trip, quote(key, safe=""), quote(next_page, safe="").replace(".", "%2E"),
                          "renewal" if renewal else ""))
        response.set_cookie(self.cookie_name, value, max_age=LEAVING_SECONDS,
                            path=public_prefix(request), httponly=True, samesite="lax",
                            secure=request.headers.get("x-forwarded-proto") == "https")
        return response

    async def _arrive(self, gate: AccountGate, request: Request) -> Response:
        sent = request.query_params
        parts = request.cookies.get(self.cookie_name, "").split(".")
        # Only the browser that set off may arrive, and only with an answer to its question.
        if len(parts) != 4 or not parts[0] or not secrets.compare_digest(
                sent.get("state", "").encode(), _made(parts[0], "state").encode()):
            raise Refused("That took too long, or was started somewhere else. Try again.")
        trip, key, next_page = parts[0], unquote(parts[1]), gate.page_in_app(unquote(parts[2]))
        if sent.get("iss", self.at) != self.at:
            raise NoAnswer("the answer was from somewhere else")
        if sent.get("error") == "access_denied":
            raise Refused(f"You weren't let in. Ask whoever runs {gate.title} to give you "
                          "access to it.")
        if "error" in sent or not sent.get("code"):
            raise NoAnswer(f"it refused: {sent.get('error', '')[:60]!r}")
        claims, renewal = await asyncio.to_thread(self._identify, sent["code"], trip)
        if self.group and self.group not in _groups(claims):
            raise Refused(f"You don't have {gate.title} yet. Ask whoever runs it to give you "
                          "access.")
        # One renewal does for all of someone's browsers, so only their first sign-in asks.
        if not (renewal or parts[3] or self.accounts.has_renewal(self.at, claims["sub"])):
            found = await asyncio.to_thread(self._provider)
            if "offline_access" in found.get("scopes_supported", []):
                return await self._go(request, key, next_page, renewal=True)
        here = self.accounts.who(request.cookies.get(self.accounts.cookie_name, ""))
        name = next((claims[k] for k in ("preferred_username", "name")
                     if isinstance(claims.get(k), str)), "")
        try:
            person = self.accounts.arrive(self.at, claims["sub"], name, renewal, key=key,
                                          here=here, add=self.adds_people)
        except AccountError as e:
            raise Refused(str(e)) from None
        response = RedirectResponse(public_prefix(request) + next_page[1:], status_code=303)
        response.delete_cookie(self.cookie_name, path=public_prefix(request))
        gate.give_cookie(request, response, self.accounts.let_in(person))
        return response

    # --- whether someone may still come in ---

    async def still_allowed(self, person: str) -> bool:
        kept = self.accounts.login_of(person)
        if kept is None:
            # From before signing in was done there. They move over when they next sign in.
            who = self.accounts.person(person)
            return who is not None and not who.removed
        if kept.place != self.at:
            return False
        if time.time() - kept.checked < CHECK_SECONDS:
            return True
        return await asyncio.to_thread(self._check, person)

    def _check(self, person: str) -> bool:
        with self._lock:
            lock = self._checking.setdefault(person, threading.Lock())
        with lock:
            kept, now = self.accounts.login_of(person), time.time()
            if kept is None or kept.place != self.at:
                return False
            if now - kept.checked < CHECK_SECONDS:      # someone else just asked
                return True
            if kept.renewal and now >= self._retry.get(person, 0):
                self._retry[person] = now + RETRY_SECONDS
                try:
                    claims, renewal = self._renew(kept.renewal)
                    gone = self.group and self.group not in _groups(claims)
                    # Someone deleted there may come back as nobody, which is an answer.
                    if not gone and claims.get("sub", kept.subject) != kept.subject:
                        raise NoAnswer("it described someone else")
                except NoAnswer as e:
                    logger.warning("couldn't ask %s about a person: %s", self.name, e)
                except Refused:
                    logger.info("person %s has to sign in again", person)
                    self.accounts.sign_in_again(person)
                    return False
                else:
                    if gone:
                        logger.info("person %s no longer has access", person)
                        self.accounts.lock_out(person)
                        return False
                    self.accounts.renewed(person, renewal or kept.renewal)
                    return True
            return now - kept.checked < UNANSWERED_SECONDS

    # --- talking to the provider ---

    def _provider(self) -> dict:
        with self._lock:
            if self._found and time.monotonic() - self._found[0] < CHECK_SECONDS:
                return self._found[1]
        status, found = call(self.at.rstrip("/") + "/.well-known/openid-configuration")
        if status != 200 or found.get("issuer") != self.at:
            raise NoAnswer(f"its settings say it is {str(found.get('issuer'))[:100]!r}, "
                           f"not {self.at!r}")
        for name in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint"):
            if name in found or name != "userinfo_endpoint":
                try:
                    _check_address(str(found.get(name, "")))
                except RuntimeError as e:
                    raise NoAnswer(f"{name}: {e}") from None
        with self._lock:
            self._found = (time.monotonic(), found)
        return found

    def _identify(self, code: str, trip: str) -> tuple[dict, str | None]:
        status, answer = self._token({"grant_type": "authorization_code", "code": code,
                                      "redirect_uri": self.back,
                                      "code_verifier": _made(trip, "verifier")})
        if status != 200:
            raise NoAnswer(f"it wouldn't swap the code: {_reason(status, answer)}")
        token = answer.get("id_token")
        if not isinstance(token, str):
            raise NoAnswer("it sent no id_token")
        claims = self._checked(token, _made(trip, "nonce"))
        return self._more(answer, claims), _text(answer.get("refresh_token"))

    def _checked(self, token: str, nonce: str) -> dict:
        """Its signature isn't checked: it came straight from the provider over HTTPS,
        which OpenID Connect accepts in its place (Core 3.1.3.7). Never pass this one
        that came through a browser."""
        try:
            part = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            audience = claims["aud"]
            for_us = audience == self.id or (isinstance(audience, list) and self.id in audience
                                             and claims.get("azp", self.id) == self.id)
            good = (claims["iss"] == self.at and for_us and claims["nonce"] == nonce
                    and float(claims["exp"]) > time.time() - 60
                    and isinstance(claims["sub"], str) and 0 < len(claims["sub"]) <= 255)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            good = False
        if not good:
            raise NoAnswer("its id_token isn't for this app and this sign-in")
        return claims

    def _more(self, answer: dict, claims: dict) -> dict:
        """Some providers only give names and groups when asked separately."""
        where, token = self._provider().get("userinfo_endpoint"), _text(answer.get("access_token"))
        if not where or not token:
            return claims
        status, more = call(where, bearer=token)
        if status != 200:
            raise NoAnswer(f"it wouldn't say who this is: {_reason(status, more)}")
        if "sub" in claims and more.get("sub") != claims["sub"]:
            raise NoAnswer("it described someone else")
        return {**claims, **more}

    def _renew(self, renewal: str) -> tuple[dict, str | None]:
        status, answer = self._token({"grant_type": "refresh_token", "refresh_token": renewal})
        if status == 400 and answer.get("error") == "invalid_grant":
            raise Refused("sign in again")
        if status != 200:
            raise NoAnswer(f"it wouldn't renew: {_reason(status, answer)}")
        return self._more(answer, {}), _text(answer.get("refresh_token"))

    def _token(self, form: dict[str, str]) -> tuple[int, dict]:
        pair = f"{quote(self.id, safe='')}:{quote(self._secret, safe='')}"
        return call(self._provider()["token_endpoint"], form=form,
                    basic=base64.b64encode(pair.encode()).decode())


def call(url: str, *, form: dict[str, str] | None = None, basic: str = "",
         bearer: str = "") -> tuple[int, dict]:
    headers = {"Accept": "application/json", "User-Agent": "natpat-kit"}
    if basic or bearer:
        headers["Authorization"] = f"Basic {basic}" if basic else f"Bearer {bearer}"
    body = urlencode(form).encode() if form is not None else None
    try:
        try:
            with _opener.open(Call(url, data=body, headers=headers),
                              timeout=TIMEOUT_SECONDS) as sent:
                status, raw = sent.status, sent.read(MAX_ANSWER)
        except HTTPError as e:
            with e:
                status, raw = e.code, e.read(MAX_ANSWER)
        if status >= 500:
            raise NoAnswer(f"status {status}")
        answer = json.loads(raw)
    except (OSError, ValueError) as e:      # URLError and a timeout are OSErrors
        raise NoAnswer(f"{type(e).__name__} from {urlsplit(url).path}") from None
    if not isinstance(answer, dict):
        raise NoAnswer("not a JSON object")
    return status, answer


class _Stay(HTTPRedirectHandler):
    """A redirect would take the app's secret somewhere else."""

    def redirect_request(self, *args, **kwargs):
        return None


_opener = build_opener(_Stay)


def _check_address(url: str) -> None:
    parts = urlsplit(url)
    if not (parts.scheme == "https" and parts.hostname
            or parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1")):
        raise RuntimeError(f"signing in must be at an https address, not {url[:100]!r}")


def _sha(value: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()).rstrip(b"=").decode()


def _made(trip: str, what: str) -> str:
    """One of the secrets of a trip. Knowing one doesn't give the others."""
    return _sha(f"{what}:{trip}")


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _groups(claims: dict) -> list:
    groups = claims.get("groups")
    return groups if isinstance(groups, list) else []


def _reason(status: int, answer: dict) -> str:
    return f"{status} {str(answer.get('error', ''))[:60]}"


def _link_is_over(gate: AccountGate) -> Response:
    return page(gate.title, gate.accent, "<h1>This link no longer works</h1>"
                "<p>It has been used or has run out. Ask for a new one.</p>", status=404)


def _new_password(label: str) -> str:
    return f"""<label for="password">{label}, at least {MIN_PASSWORD} characters</label>
  <input id="password" name="password" type="password" autocomplete="new-password"
         minlength="{MIN_PASSWORD}" required>
  <label for="again">The same again</label>
  <input id="again" name="again" type="password" autocomplete="new-password" required>"""
