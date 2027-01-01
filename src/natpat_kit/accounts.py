"""The people who can use an app, in one SQLite file in its data folder."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from natpat_kit.secrets import dev_mode, secret

logger = logging.getLogger("natpat_kit")

DAY = 24 * 60 * 60
SESSION_SECONDS = 365 * DAY
JOIN_SECONDS = 7 * DAY
MIN_PASSWORD, MAX_PASSWORD = 8, 1000
MAX_NAME = 40
# Who is using an app that has no accounts yet, on a laptop. The first account
# gets the same id, and so what was made before there was one.
DEV_PERSON = "1"

# ids are never reused, so an app's data can't pass to someone new. Everything
# handed out that lets someone in (a cookie, a link, a token) is one row in
# `keys`, and only its hash is kept.
_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS people (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, name_key TEXT, password TEXT,
    created INTEGER NOT NULL, removed INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS people_name ON people (name_key) WHERE removed IS NULL;
CREATE TABLE IF NOT EXISTS keys (
    hash TEXT PRIMARY KEY, kind TEXT NOT NULL, person INTEGER, connection TEXT,
    expires INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS keys_person ON keys (person);
CREATE TABLE IF NOT EXISTS connections (
    id TEXT PRIMARY KEY, person INTEGER NOT NULL, client TEXT NOT NULL, name TEXT NOT NULL,
    created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY, data TEXT NOT NULL, created INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS logins (
    person INTEGER PRIMARY KEY, place TEXT NOT NULL, subject TEXT NOT NULL, renewal TEXT,
    checked INTEGER NOT NULL, UNIQUE (place, subject));
COMMIT;
"""


class AccountError(Exception):
    """Something the person can put right. The message is shown to them."""


@dataclass(frozen=True)
class Person:
    id: str
    name: str | None
    joined: bool
    removed: bool

    @property
    def keeps_name(self) -> bool:
        """Someone let back in may find their name taken, so they can choose again."""
        return self.joined and not self.removed


@dataclass(frozen=True)
class Key:
    person: str | None
    connection: str | None
    expires: int
    data: dict


@dataclass(frozen=True)
class Connection:
    id: str
    name: str
    created: int


@dataclass(frozen=True)
class OtherLogin:
    """Who someone is somewhere else. `renewal` is for asking about them again. It is
    kept as it is, because it has to be sent, and is no use without the app's secret."""
    place: str
    subject: str
    renewal: str | None
    checked: int


class Accounts:
    """Checks who a request is from, for AccountGate and McpRoute.

    Every person has an id that never changes, which person(request) returns and
    the app keeps on its records. People are added with a one-time link, made on
    the server by `python -m natpat_kit invite`.

    path          the file to keep them in; ACCOUNTS_DB if left out
    public_url    the app's address; PUBLIC_URL if left out
    cookie_prefix "docs" makes a cookie called docs_session. Give each app its
                  own, so their cookies can't be mixed up
    """

    def __init__(self, path: str | None = None, *, cookie_prefix: str = "app",
                 public_url: str | None = None) -> None:
        path = path or _setting("ACCOUNTS_DB")
        self.public_url = (public_url or _setting("PUBLIC_URL")).rstrip("/")
        self.cookie_name = f"{cookie_prefix}_session"
        self.dev = dev_mode()
        # Set by McpRoute, so the Account page can say how to connect a chat app.
        self.connector = False
        if self.dev and urlsplit(self.public_url).hostname not in ("localhost", "127.0.0.1"):
            raise RuntimeError("refusing to start: DEV_MODE lets anyone in while there are no "
                               f"accounts, but this app is at {self.public_url}")
        # Made here so that nobody else on the computer can read it.
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.executescript(_SCHEMA)
        from natpat_kit.identity import from_settings
        self.identity = from_settings(self)
        if self._open():
            logger.warning("DEV_MODE: there are no accounts, so everyone is a local test user")

    # --- the database ---

    def run(self, sql: str, *args) -> list[tuple]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    @contextmanager
    def together(self) -> Iterator[None]:
        """All of it happens or none does, with nobody else's in between."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    # --- things handed out, and later given back ---

    def give(self, kind: str, seconds: int, *, person: str | None = None,
             connection: str | None = None, data: dict | None = None) -> str:
        value, now = secrets.token_urlsafe(32), int(time.time())
        with self._lock:
            self.run("DELETE FROM keys WHERE expires <= ?", now)
            self.run("INSERT INTO keys VALUES (?, ?, ?, ?, ?, ?)", _hash(value), kind,
                     person, connection, now + seconds, json.dumps(data or {}))
        return value

    def find(self, kind: str, value: str) -> Key | None:
        rows = self.run("SELECT person, connection, expires, data FROM keys "
                        "WHERE hash = ? AND kind = ? AND expires > ?",
                        _hash(value), kind, int(time.time()))
        if not rows:
            return None
        person, connection, expires, data = rows[0]
        return Key(None if person is None else str(person), connection, expires, json.loads(data))

    def take(self, kind: str, value: str) -> bool:
        """Use it up. True for only one caller, however many try at once."""
        return bool(self.run("DELETE FROM keys WHERE hash = ? AND kind = ? AND expires > ? "
                             "RETURNING 1", _hash(value), kind, int(time.time())))

    def drop(self, kind: str, value: str) -> None:
        self.run("DELETE FROM keys WHERE hash = ? AND kind = ?", _hash(value), kind)

    def expire_in(self, kind: str, value: str, seconds: int) -> None:
        """Let it work for this much longer at most."""
        self.run("UPDATE keys SET expires = min(expires, ?) WHERE hash = ? AND kind = ?",
                 int(time.time()) + seconds, _hash(value), kind)

    # --- who a request is from ---

    def who(self, cookie: str) -> str | None:
        """Whose browser this is."""
        found = self.find("session", cookie) if cookie else None
        if found:
            return found.person
        return DEV_PERSON if self._open() else None

    def who_token(self, token: str) -> str | None:
        """Whose chat app this is."""
        found = self.find("access", token) if token else None
        return found.person if found else None

    async def still_allowed(self, person: str) -> bool:
        """Whether someone with a good cookie or token may still come in. Somewhere else
        may decide that, and is asked now and then."""
        return await self.identity.still_allowed(person)

    def _open(self) -> bool:
        return self.dev and not self.any_joined()

    def any_joined(self) -> bool:
        return bool(self.run(f"SELECT 1 FROM people WHERE {_JOINED} AND removed IS NULL LIMIT 1"))

    # --- signing in ---

    def sign_in(self, form: Mapping[str, str]) -> str | None:
        rows = self.run("SELECT id, password FROM people WHERE name_key = ? AND removed IS NULL",
                        _name_key(form.get("name", "")))
        person, kept = rows[0] if rows else (None, None)
        # Just as slow for a name that isn't there, so the time taken doesn't say.
        right = _password_matches(form.get("password", ""), kept or _NOBODY)
        if not (right and kept):
            return None
        with self.together():
            # Checking took a moment. They may have been removed since, or have a
            # new password.
            if not self.run("SELECT 1 FROM people WHERE id = ? AND password = ? "
                            "AND removed IS NULL", person, kept):
                return None
            return self.let_in(str(person))

    def sign_out(self, cookie: str) -> None:
        self.drop("session", cookie)

    def change_password(self, person: str, old: str, new: str) -> str:
        """Signs their other browsers out, and returns a new cookie for this one."""
        _check_password(new)
        rows = self.run("SELECT password FROM people WHERE id = ? AND removed IS NULL", person)
        if not (rows and rows[0][0] and _password_matches(old, rows[0][0])):
            raise AccountError("Your current password is not right.")
        kept = _scramble(new)
        with self.together():
            if not self.run("UPDATE people SET password = ? WHERE id = ? AND password = ? "
                            "AND removed IS NULL RETURNING 1", kept, person, rows[0][0]):
                raise AccountError("Your password was changed somewhere else.")
            self.run("DELETE FROM keys WHERE person = ? AND kind IN ('session', 'join')", person)
            return self.give("session", SESSION_SECONDS, person=person)

    def let_in(self, person: str) -> str:
        """The cookie for someone who has shown who they are."""
        return self.give("session", SESSION_SECONDS, person=person)

    # --- people who sign in somewhere else ---

    def login_of(self, person: str) -> OtherLogin | None:
        rows = self.run("SELECT place, subject, renewal, checked FROM logins WHERE person = ?",
                        person)
        return OtherLogin(*rows[0]) if rows else None

    def has_renewal(self, place: str, subject: str) -> bool:
        return bool(self.run("SELECT 1 FROM logins WHERE place = ? AND subject = ? AND renewal "
                             "IS NOT NULL", place, subject))

    def has_password(self, person: str) -> bool:
        return bool(self.run("SELECT 1 FROM people WHERE id = ? AND password IS NOT NULL "
                             "AND removed IS NULL", person))

    def arrive(self, place: str, subject: str, name: str, renewal: str | None, *,
               key: str = "", here: str | None = None, add: bool = False) -> str:
        """The person here that a login from somewhere else belongs to.

        key      a one-time link they opened, which ties the login to its person
        here     who this browser is already signed in as
        renewal  None keeps the one there is
        add      whether someone new becomes a person
        """
        with self.together():
            rows = self.run("SELECT l.person, p.removed, l.renewal FROM logins l JOIN people p "
                            "ON p.id = l.person WHERE place = ? AND subject = ?", place, subject)
            known, removed = (str(rows[0][0]), rows[0][1]) if rows else (None, None)
            renewal = renewal or (rows[0][2] if rows else None)
            if key:
                link = self.find("join", key)
                if link is None or link.person is None:
                    raise AccountError("That link no longer works. Ask for a new one.")
                if known not in (None, link.person):
                    raise AccountError("You already use this app with that login, as someone else.")
                self.take("join", key)
                person = link.person
            elif known:
                if removed is not None:
                    raise AccountError("You can't use this app any more.")
                person = known
            else:
                person = self._moving(here, name) or self._new(name, add)
            self.run("INSERT INTO logins VALUES (?, ?, ?, ?, ?) ON CONFLICT (person) DO UPDATE SET "
                     "place = excluded.place, subject = excluded.subject, "
                     "renewal = excluded.renewal, checked = excluded.checked",
                     person, place, subject, renewal, int(time.time()))
            # Their old password would otherwise work again if the app went back to passwords.
            self.run("UPDATE people SET password = NULL WHERE id = ?", person)
            old = self.run("SELECT name FROM people WHERE id = ? AND (name IS NULL OR removed "
                           "IS NOT NULL)", person)
            if old:     # new here, or back after someone may have taken their name
                name = self._free_name(old[0][0] or name)
                self.run("UPDATE people SET name = ?, name_key = ?, removed = NULL WHERE id = ?",
                         name, _name_key(name), person)
            return person

    def _moving(self, here: str | None, name: str) -> str | None:
        """Someone who joined with a password, signing in elsewhere for the first time
        in a browser that knows them. Another name means someone else is using it."""
        rows = self.run("SELECT 1 FROM people WHERE id = ? AND name_key = ? AND password IS NOT "
                        "NULL AND id NOT IN (SELECT person FROM logins)", here, _name_key(name))
        return here if rows else None

    def _new(self, name: str, add: bool) -> str:
        if not add:
            raise AccountError("You need an invitation to use this app. Ask whoever runs it.")
        if self.run("SELECT 1 FROM people WHERE password IS NOT NULL AND removed IS NULL AND id "
                    "NOT IN (SELECT person FROM logins) LIMIT 1"):
            # They may be that person, and would find their things gone.
            raise AccountError("Someone here hasn't moved to this way of signing in yet. If that "
                               "is you, use a browser where you are still signed in, or ask for a "
                               "link. If not, ask whoever runs this app.")
        name = self._free_name(name)
        return str(self.run("INSERT INTO people (name, name_key, created) VALUES (?, ?, ?) "
                            "RETURNING id", name, _name_key(name), int(time.time()))[0][0])

    def _free_name(self, name: str) -> str:
        name = " ".join("".join(c for c in name if c.isprintable()).split()).lstrip("# ")
        name, n = name[:MAX_NAME - 4].strip() or "Someone", 1
        free = name
        while self._id_of(free) is not None:
            n += 1
            free = f"{name} {n}"
        return free

    def renewed(self, person: str, renewal: str) -> None:
        self.run("UPDATE logins SET renewal = ?, checked = ? WHERE person = ?", renewal,
                 int(time.time()), person)

    def sign_in_again(self, person: str) -> None:
        """Signed out everywhere. Connected chat apps work again once they're back."""
        with self.together():
            self.run("UPDATE logins SET renewal = NULL, checked = 0 WHERE person = ?", person)
            self.run("DELETE FROM keys WHERE person = ? AND kind = 'session'", person)

    def lock_out(self, person: str) -> None:
        """Signed out everywhere, and chat apps disconnected. They stay a person here,
        and get back in if they are let in again."""
        with self.together():
            self.run("UPDATE logins SET renewal = NULL, checked = 0 WHERE person = ?", person)
            self._forget_keys(person)

    def _forget_keys(self, person: str | int) -> None:
        self.run("DELETE FROM keys WHERE person = ?", person)
        self.run("DELETE FROM connections WHERE person = ?", person)

    # --- one-time links ---

    def invite(self, name: str | None = None) -> str:
        """The link for a new person to join with. `name` is a suggestion."""
        name = _clean_name(name) if name else None
        with self.together():
            if name and self._id_of(name) is not None:
                raise AccountError(f"There is already someone called {name}.")
            person = self.run("INSERT INTO people (name, name_key, created) VALUES (?, ?, ?) "
                              "RETURNING id", name, _name_key(name) if name else None,
                              int(time.time()))[0][0]
            return self._join_link(person)

    def reset(self, who: str) -> str:
        """A link for someone to choose a new password. Works for an invitation
        that ran out, and for someone who was removed."""
        with self.together():
            return self._join_link(self._find_person(who, removed=True))

    def setup(self) -> str | None:
        """The link for the first person, or None if someone has already joined.
        Safe to repeat: it doesn't add another person each time."""
        with self.together():
            if self.any_joined():
                return None
            rows = self.run("SELECT id FROM people WHERE removed IS NULL ORDER BY id LIMIT 1")
            person = rows[0][0] if rows else self.run(
                "INSERT INTO people (created) VALUES (?) RETURNING id", int(time.time()))[0][0]
            return self._join_link(person)

    def _join_link(self, person: int) -> str:
        self.run("DELETE FROM keys WHERE kind = 'join' AND person = ?", person)
        return f"{self.public_url}/join/" + self.give("join", JOIN_SECONDS, person=str(person))

    def joining(self, key: str) -> Person | None:
        """Who a link is for, while it still works."""
        found = self.find("join", key)
        return self.person(found.person) if found and found.person else None

    def join(self, key: str, name: str, password: str) -> str | None:
        """Use a link, and return the cookie. None if it no longer works. `name`
        is for a new person, or one let back in: anyone else keeps theirs."""
        who = self.joining(key)
        if who is None:
            return None
        name = who.name if who.keeps_name and who.name else _clean_name(name)
        _check_password(password)
        kept = _scramble(password)
        with self.together():
            if not self.take("join", key):
                return None
            other = self._id_of(name)
            if other is not None and str(other) != who.id:
                raise AccountError(f"There is already someone called {name}.")
            self.run("UPDATE people SET name = ?, name_key = ?, password = ?, removed = NULL "
                     "WHERE id = ?", name, _name_key(name), kept, who.id)
            self.run("DELETE FROM logins WHERE person = ?", who.id)
            self.run("DELETE FROM keys WHERE person = ? AND kind = 'session'", who.id)
            return self.let_in(who.id)

    # --- people ---

    def people(self) -> list[Person]:
        return [_person(row) for row in self.run(_PEOPLE + " ORDER BY id")]

    def person(self, id: str) -> Person | None:
        rows = self.run(_PEOPLE + " WHERE id = ?", id)
        return _person(rows[0]) if rows else None

    def name(self, id: str) -> str:
        """What to call a person on a page."""
        found = self.person(id)
        return (found and found.name) or ("Local test user" if self.dev else "Someone")

    def remove(self, who: str) -> Person:
        """Lock someone out, everywhere, now. The app's data about them stays."""
        with self.together():
            person = self._find_person(who, removed=False)
            self.run("UPDATE people SET removed = ? WHERE id = ?", int(time.time()), person)
            self._forget_keys(person)
        found = self.person(str(person))
        assert found is not None
        return found

    def _id_of(self, name: str) -> int | None:
        rows = self.run("SELECT id FROM people WHERE name_key = ? AND removed IS NULL",
                        _name_key(name))
        return rows[0][0] if rows else None

    def _find_person(self, who: str, *, removed: bool) -> int:
        """By name, or by id written as #3: names can be shared with someone removed."""
        if who.startswith("#"):
            rows = self.run("SELECT id, removed FROM people WHERE id = ?", who[1:])
        else:
            rows = self.run("SELECT id, removed FROM people WHERE name_key = ? "
                            "ORDER BY removed IS NOT NULL", _name_key(who))
        current = [id for id, gone in rows if gone is None]
        gone = [id for id, gone in rows if gone is not None]
        if current:
            return current[0]
        if gone and not removed:
            raise AccountError(f"{who} has already been removed.")
        if len(gone) > 1:
            raise AccountError(f"More than one {who} was removed: use the number instead, one of "
                               + ", ".join(f"#{id}" for id in gone))
        if not gone:
            raise AccountError(f"There is nobody called {who}.")
        return gone[0]

    # --- connected chat apps ---

    def connections(self, person: str) -> list[Connection]:
        """Those that still work: one unused for long enough has run out."""
        return [Connection(*row) for row in self.run(
            "SELECT id, name, created FROM connections c WHERE person = ? AND EXISTS "
            "(SELECT 1 FROM keys WHERE connection = c.id AND kind = 'refresh' AND expires > ?) "
            "ORDER BY created", person, int(time.time()))]

    def disconnect(self, person: str, connection: str) -> None:
        with self.together():
            if self.run("DELETE FROM connections WHERE id = ? AND person = ? RETURNING 1",
                        connection, person):
                self.run("DELETE FROM keys WHERE connection = ?", connection)


_JOINED = "(password IS NOT NULL OR id IN (SELECT person FROM logins))"
_PEOPLE = f"SELECT id, name, {_JOINED}, removed IS NOT NULL FROM people"


def _person(row) -> Person:
    return Person(str(row[0]), row[1], bool(row[2]), bool(row[3]))


def _setting(name: str) -> str:
    value = secret(name)
    if not value:
        raise RuntimeError(f"refusing to start without {name} in the app's environment")
    return value


def _hash(value: str) -> str:
    """Enough for what the kit makes itself, which nobody can guess."""
    return hashlib.sha256(value.encode()).hexdigest()


def _name_key(name: str) -> str:
    return " ".join(name.split()).casefold()


def _clean_name(name: str) -> str:
    name = " ".join(name.split())
    if not name or len(name) > MAX_NAME or not name.isprintable() or name.startswith("#"):
        raise AccountError(f"Choose a name of up to {MAX_NAME} letters, not starting with #.")
    return name


def _check_password(password: str) -> None:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise AccountError(f"Choose a password of at least {MIN_PASSWORD} characters.")


# Slow on purpose, so a stolen file doesn't give up passwords. One of the
# strengths OWASP lists; it takes 16 MB.
_N, _R, _P = 2 ** 14, 8, 5


def _scramble(password: str) -> str:
    salt = secrets.token_bytes(16)
    made = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${made.hex()}"


def _password_matches(password: str, kept: str) -> bool:
    _, n, r, p, salt, expected = kept.split("$")
    if len(password) > MAX_PASSWORD:
        return False
    made = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p))
    return hmac.compare_digest(made, bytes.fromhex(expected))


_NOBODY = f"scrypt${_N}${_R}${_P}${'00' * 16}${'00' * 64}"
