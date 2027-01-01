# natpat-kit

The code every app on natpat.net needs identically: accounts and a sign-in page,
a connector that ChatGPT and Claude can sign in to, and headers for its pages. It
works with FastAPI or plain Starlette.

## Using it

```sh
uv add "natpat-kit @ git+https://github.com/gnatpat/natpat-kit"
```

```python
from natpat_kit import AccountGate, Accounts, McpRoute, PageHeaders, person, require_secrets

require_secrets("OTHER_API_KEY")        # any the app needs
accounts = Accounts(cookie_prefix="docs")

# The last one added sees a request first.
app.add_middleware(AccountGate, accounts=accounts, title="Docs", accent="#0969da",
                   keep_params={"d"})
app.add_middleware(PageHeaders)
app.add_middleware(McpRoute, server=mcp, tokens=accounts)
```

The app then links to `account` somewhere, and keeps `person(request)` on each
record. In an MCP tool that is `person(ctx.request_context.request)`. It is a
permanent id, such as `"1"`; `accounts.name(id)` is what to call them.

Each part works alone. `examples/notes.py` is a whole app you can run.

| Part | What it does |
|---|---|
| `Accounts` | The app's people, in one SQLite file: names, scrambled passwords, who is signed in and which chat apps are connected. |
| `AccountGate` | Every path needs someone signed in, except those in `open` (`/health`). Signed out, an address opened in a browser shows the sign-in form, and anything a page fetches gets a plain 401. Signing in returns to the address that was opened, with the parts after its `?` named in `keep_params`: `{"d"}` keeps `?d=abc`. Adds `/account`, `/join/<key>` and `/allow`. |
| `McpRoute` | Answers `/mcp` for `server`, an `MCPServer` from the `mcp` library. A chat app is given only that address, and signs the person in with OAuth. |
| `PageHeaders` | Makes browsers check for a new version on every load, so a deploy shows up on a plain reload, and limits what the page can load (`csp`). The default allows only the app's own files and no inline scripts or styles. A response that sets its own header keeps it. |
| `require_secrets` | Refuses to start while a secret is empty, except in `DEV_MODE`. |

The app must be made at import or in a `create_app()` factory, not in its
lifespan: uvicorn ignores an error there and serves anyway.

## Settings

Plain environment variables, so the app runs anywhere:

| Setting | |
|---|---|
| `ACCOUNTS_DB` | The file to keep accounts in. Put it in the app's data folder and back it up. |
| `PUBLIC_URL` | The app's address, such as `https://example.com/docs`. |
| `DEV_MODE` | `1` on a laptop only. An app with no accounts is then open, as a local test user who is person `"1"`. Refused unless `PUBLIC_URL` is on this computer. |

These are for [signing in somewhere else](#signing-in-somewhere-else): `SIGN_IN_AT`,
`SIGN_IN_ID`, `SIGN_IN_SECRET`, `SIGN_IN_GROUP`, `SIGN_IN_ADDS_PEOPLE`, `SIGN_OUT_AT`.

If the app isn't at the root of its site, the web server must take its path off
each request and send it as `X-Forwarded-Prefix`.

With [npd](https://github.com/gnatpat/npd) that is:

```toml
[app]
after_install = "setup"         # prints the link for the first account

[nginx]
strip_prefix = true

[dev]
start = "env DEV_MODE=1 uv run uvicorn docs.app:app --reload --host 127.0.0.1 --port $PORT"

[env]
ACCOUNTS_DB = "$NPD_DATA_DIR/accounts.db"
PUBLIC_URL = "$NPD_PUBLIC_URL"

[backup]
sqlite = ["$NPD_DATA_DIR/accounts.db"]     # and the app's own database

[commands]
setup = "uv run python -m natpat_kit setup"
invite = "uv run python -m natpat_kit invite"
people = "uv run python -m natpat_kit people"
reset = "uv run python -m natpat_kit reset"
remove = "uv run python -m natpat_kit remove"
```

## Managing people

There are no admins in the app. Whoever can log in to its server runs, with
`npd run <app> …` or `python -m natpat_kit …`:

| Command | What it does |
|---|---|
| `setup` | Prints a link for the first person. Does nothing once someone has joined. |
| `invite [name]` | Prints a link for someone new, who chooses a name and password. They have an id from this moment. |
| `people` | Lists everyone. |
| `reset <name>` | Prints a link for someone to choose a new password, or to come back after being removed. |
| `remove <name>` | Locks someone out everywhere, and keeps their data. |

A link works once, for 7 days. A name can also be a number, such as `'#2'`.

## Signing in somewhere else

An app keeps its own passwords unless it is told where else people sign in. That can be
any OpenID Connect provider, such as Authelia, Keycloak or Google, and one login then
works for several apps. The app's code doesn't change, only its settings:

| Setting | |
|---|---|
| `SIGN_IN_AT` | The provider's address, exactly as it gives it (its "issuer"). |
| `SIGN_IN_ID`, `SIGN_IN_SECRET` | What the provider calls this app, and the secret it gave you. Tell it to send people back to `<PUBLIC_URL>/login/back`. |
| `SIGN_IN_GROUP` | Optional. Only people the provider says are in this group get in. |
| `SIGN_IN_ADDS_PEOPLE` | `1` makes someone new a person here when they first arrive. Use it only if the provider decides who may use the app. Without it, they need a link from `invite`. |
| `SIGN_OUT_AT` | Optional. Where signing out goes next, to sign out there too. |

The app still has its own people, with the same permanent ids, and its own chat app
connections. It asks the provider about each of them at most hourly, when they use it:
someone who loses access is locked out, and if there is no answer people carry on for a
week. That takes a renewal token, which a provider may ask the person to agree to. They are
asked the first time they use the app, not on each device. A provider that gives none means
signing in once a week.

**Turning it on** signs nobody out. Each person moves over by opening `login` in a browser
where they are signed in, if their name is the same in both places. Otherwise `reset` gives
a link that ties them to whoever signs in with it. Nobody new is added until everyone has
moved or been removed: `people` shows who hasn't.

**Turning it off** brings back the app's own passwords. `reset` gives each person a link to
choose one, and they keep their id.

To add another way of signing in, write an `Identity` (`identity.py`).

## Moving an app from token links

`McpRoute(…, tokens=accounts, old_links=…)` keeps earlier links working while
people reconnect. Give it an object with `who(token)`, which returns the person's
id or None. Take it out once everyone has moved.

## One shared password

`PasswordGate` with `OnePassword`, and `McpRoute` with `OneToken`, are the way
apps worked before accounts. Everyone is `"me"`. New apps should use accounts.

```python
app.add_middleware(PasswordGate, title="Docs", accent="#0969da",
                   login=OnePassword("APP_PASSWORD", cookie_prefix="docs"), keep_params={"d"})
app.add_middleware(McpRoute, server=mcp, tokens=OneToken("MCP_TOKEN"))
```

The connector's token is the end of the link, `/mcp/<token>`, or an
`Authorization: Bearer` header. An app updating from a version without
`DEV_MODE` must set it in its dev command and its tests, or it won't start there
without its secrets.

## Changing it

```sh
uv run pytest
```

An app stays on the version in its `uv.lock`. After pushing a change here, in
each app that should get it:

```sh
uv lock --upgrade-package natpat-kit
```

then run its tests and push.

What belongs here is code that should be the same in every app, where one fix
should reach them all. Something only one app needs stays in that app, and
starting code that each app goes on to edit belongs in a template.
