import os
import stat
import threading

import pytest

from natpat_kit import accounts as module
from natpat_kit.__main__ import main
from natpat_kit.accounts import AccountError, Accounts

URL = "https://example.test/notes"
PW = "correct horse"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(module, "_N", 2)
    monkeypatch.setattr(module, "_NOBODY", "scrypt$2$8$5$00$00")
    monkeypatch.delenv("DEV_MODE")


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "accounts.db")


@pytest.fixture
def accounts(path):
    return Accounts(path, public_url=URL)


def key(link):
    assert link.startswith(URL + "/join/")
    return link.rpartition("/")[2]


def add(accounts, name, password=PW):
    """Their id and cookie."""
    cookie = accounts.join(key(accounts.invite()), name, password)
    return accounts.who(cookie), cookie


def later(monkeypatch, seconds):
    now = module.time.time() + seconds
    monkeypatch.setattr(module.time, "time", lambda: now)


def test_someone_invited_joins_with_a_name_and_password_and_is_signed_in(accounts):
    id, cookie = add(accounts, "  Sam   Jones ")
    assert accounts.who(cookie) == id == "1"
    assert accounts.name(id) == "Sam Jones"
    again = accounts.sign_in({"name": "sam jones", "password": PW})
    assert again != cookie and accounts.who(again) == id


@pytest.mark.parametrize("form", [{}, {"name": "Sam"}, {"name": "Sam", "password": "wrong"},
                                  {"name": "Sam", "password": ""}, {"name": "Al", "password": PW},
                                  {"name": "", "password": ""}, {"name": "Sam", "password": "x" * 5000}])
def test_anything_wrong_does_not_sign_in(accounts, form):
    add(accounts, "Sam")
    accounts.invite("Al")
    assert accounts.sign_in(form) is None


@pytest.mark.parametrize("cookie", ["", "nope", "é"])
def test_a_wrong_cookie_is_nobody(accounts, cookie):
    assert accounts.who(cookie) is None
    add(accounts, "Sam")
    assert accounts.who(cookie) is None


def test_the_file_gives_up_no_password_or_key(accounts, path):
    link = accounts.invite("Al")
    _, cookie = add(accounts, "Sam")
    kept = open(path, "rb").read()
    for value in (PW, cookie, key(link)):
        assert value.encode() not in kept
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_everything_is_still_there_after_a_restart(accounts, path):
    id, cookie = add(accounts, "Sam")
    assert Accounts(path, public_url=URL).who(cookie) == id


def test_a_link_works_once(accounts):
    k = key(accounts.invite())
    assert accounts.join(k, "Sam", PW)
    assert accounts.join(k, "Eve", PW) is None
    assert [p.name for p in accounts.people()] == ["Sam"]


def test_a_link_opened_twice_at_once_still_works_once(accounts):
    k, got = key(accounts.invite()), []
    threads = [threading.Thread(target=lambda n=n: got.append(accounts.join(k, n, PW)))
               for n in ("A", "B", "C", "D", "E", "F")]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(got) == 6 and sum(c is not None for c in got) == 1


def test_a_link_runs_out_and_can_be_made_again(accounts, monkeypatch):
    k = key(accounts.invite("Sam"))
    later(monkeypatch, module.JOIN_SECONDS + 1)
    assert accounts.joining(k) is None and accounts.join(k, "Sam", PW) is None
    assert accounts.join(key(accounts.reset("Sam")), "Sam", PW)


@pytest.mark.parametrize("name, password", [
    ("", PW), ("  ", PW), ("x" * 41, PW), ("a\0b", PW), ("#2", PW), ("Al", "short"),
    ("Al", ""), ("Al", "x" * 1001), ("SAM", PW)])
def test_a_name_or_password_that_will_not_do_leaves_the_link_working(accounts, name, password):
    add(accounts, "Sam")
    k = key(accounts.invite())
    with pytest.raises(AccountError):
        accounts.join(k, name, password)
    assert accounts.join(k, "Al", PW)


def test_two_people_are_told_apart(accounts):
    a, cookie_a = add(accounts, "A")
    b, cookie_b = add(accounts, "B", "another one")
    assert (accounts.who(cookie_a), accounts.who(cookie_b)) == (a, b) and a != b
    assert accounts.sign_in({"name": "A", "password": "another one"}) is None


def test_an_id_is_known_before_joining_and_never_reused(accounts):
    accounts.invite("Sam")
    assert [(p.id, p.joined) for p in accounts.people()] == [("1", False)]
    accounts.remove("Sam")
    accounts.invite("Sam")
    assert [(p.id, p.removed) for p in accounts.people()] == [("1", True), ("2", False)]


# --- the first person ---

def test_setup_makes_one_link_for_one_person_until_they_join(accounts):
    first, second = key(accounts.setup()), key(accounts.setup())
    assert accounts.join(first, "Eve", PW) is None      # replaced by the second
    assert len(accounts.people()) == 1
    assert accounts.join(second, "Sam", PW)
    assert accounts.setup() is None


# --- passwords ---

def test_a_reset_link_changes_the_password_and_signs_out_the_rest(accounts):
    id, cookie = add(accounts, "Sam")
    k = key(accounts.reset("sam"))
    assert accounts.who(cookie) == id and accounts.sign_in({"name": "Sam", "password": PW})
    new = accounts.join(k, "Ignored", "a new password")
    assert accounts.who(new) == id and accounts.name(id) == "Sam"
    assert accounts.who(cookie) is None
    assert accounts.sign_in({"name": "Sam", "password": PW}) is None


def test_changing_a_password_needs_the_old_one_and_signs_out_the_rest(accounts):
    id, cookie = add(accounts, "Sam")
    other, theirs = add(accounts, "Al")
    link = key(accounts.reset("Sam"))
    with pytest.raises(AccountError, match="current password"):
        accounts.change_password(id, "wrong", "a new password")
    with pytest.raises(AccountError, match="at least 8"):
        accounts.change_password(id, PW, "short")
    assert accounts.who(cookie) == id
    new = accounts.change_password(id, PW, "a new password")
    assert accounts.who(new) == id and accounts.who(cookie) is None
    assert accounts.who(theirs) == other
    assert accounts.joining(link) is None


# --- removing ---

def test_removing_someone_locks_them_out_until_they_are_reset(accounts):
    id, cookie = add(accounts, "Sam")
    token = accounts.give("access", 60, person=id, connection="c")
    link = key(accounts.reset("Sam"))
    accounts.remove("sam")
    assert accounts.who(cookie) is None and accounts.who_token(token) is None
    assert accounts.join(link, "Sam", PW) is None
    assert accounts.sign_in({"name": "Sam", "password": PW}) is None
    with pytest.raises(AccountError, match="already been removed"):
        accounts.remove("Sam")
    back = accounts.join(key(accounts.reset("Sam")), "Sam", PW)
    assert accounts.who(back) == id


def test_someone_let_back_in_can_choose_again_if_their_name_was_taken(accounts):
    first, _ = add(accounts, "Sam")
    accounts.remove("Sam")
    second, _ = add(accounts, "Sam")
    k = key(accounts.reset("#" + first))
    with pytest.raises(AccountError, match="already someone called Sam"):
        accounts.join(k, "Sam", PW)
    assert accounts.who(accounts.join(k, "Sammy", PW)) == first
    assert accounts.name(second) == "Sam"


def test_a_name_means_whoever_has_it_now(accounts):
    add(accounts, "Sam")
    accounts.remove("Sam")
    second, _ = add(accounts, "Sam")
    assert accounts.remove("Sam").id == second
    with pytest.raises(AccountError, match="#1, #2"):
        accounts.reset("Sam")
    with pytest.raises(AccountError, match="nobody called"):
        accounts.reset("Zed")


# --- on a laptop ---

def test_dev_mode_is_open_as_person_1_until_there_is_an_account(path, monkeypatch):
    monkeypatch.setenv("DEV_MODE", "1")
    accounts = Accounts(path, public_url="http://localhost:8000")
    assert accounts.who("") == accounts.who("stale") == "1"
    assert accounts.who_token("") is None and accounts.who_token("x") is None
    k = accounts.setup().rpartition("/")[2]
    assert accounts.who("") == "1"
    cookie = accounts.join(k, "Sam", PW)
    assert accounts.who("") is None and accounts.who(cookie) == "1"


@pytest.mark.parametrize("url", ["https://natpat.net/x", "http://localhost.evil.test",
                                 "https://localhost@example.test"])
def test_dev_mode_is_refused_anywhere_but_this_computer(path, monkeypatch, url):
    monkeypatch.setenv("DEV_MODE", "1")
    with pytest.raises(RuntimeError, match="DEV_MODE"):
        Accounts(path, public_url=url)


@pytest.mark.parametrize("missing", ["ACCOUNTS_DB", "PUBLIC_URL"])
def test_it_will_not_start_without_its_settings(path, monkeypatch, missing):
    monkeypatch.setenv("ACCOUNTS_DB", path)
    monkeypatch.setenv("PUBLIC_URL", URL)
    Accounts()
    monkeypatch.delenv(missing)
    with pytest.raises(RuntimeError, match=missing):
        Accounts()


# --- python -m natpat_kit ---

@pytest.fixture
def run(path, monkeypatch, capsys):
    monkeypatch.setenv("ACCOUNTS_DB", path)
    monkeypatch.setenv("PUBLIC_URL", URL + "/")

    def run(*argv):
        code = main(list(argv))
        out = capsys.readouterr()
        return code, out.out + out.err
    return run


def link_in(text):
    return next(line.strip() for line in text.splitlines() if URL in line)


def test_managing_people_from_the_server(run, accounts):
    assert accounts.join(key(link_in(run("setup")[1])), "Sam", PW)
    assert "nothing to set up" in run("setup")[1]
    link = link_in(run("invite", "Al")[1])
    assert run("people")[1].split() == ["#1", "Sam", "#2", "Al", "invited"]
    cookie = accounts.join(key(link), "Al", PW)
    code, said = run("remove", "al")
    assert code == 0 and "reset '#2'" in said and accounts.who(cookie) is None
    assert run("people")[1].split()[-1] == "removed"
    assert accounts.join(key(link_in(run("reset", "#2")[1])), "Al", PW)
    code, said = run("reset", "zed")
    assert code == 1 and said.startswith("error: There is nobody called zed")
