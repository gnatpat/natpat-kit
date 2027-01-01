# natpat-kit

natpat-kit is the code that every app on natpat.net needs identically: accounts and a
sign-in page, a connector for ChatGPT and Claude, and security headers for its pages. It
works with FastAPI or plain Starlette, and an app that uses it can run on any host.

This README covers adding it to an app, its settings, and managing the people who use the
app.

## Usage

```sh
uv add "natpat-kit @ git+https://github.com/gnatpat/natpat-kit"
uv add mcp          # only for an app with a connector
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

The app should then link to `account`, where people sign out and see their connected chat
apps, and keep `person(request)` on each record so that people see only their own. In an
MCP tool that is `person(ctx.request_context.request)`. It returns a permanent id such as
`"1"`, and `accounts.name(id)` gives the name to show.

Make the app at import or in a `create_app()` factory. uvicorn ignores an error raised in the
lifespan and serves the app anyway.

[examples/notes.py](examples/notes.py) is a complete app you can run.

## Parts

Each part can be used without the others.

| Part | What it does |
|---|---|
| `Accounts` | Keeps the app's people in one SQLite file, with who is signed in and which chat apps are connected |
| `AccountGate` | Lets in only people who are signed in, except to the paths in `open` (`/health`) |
| `McpRoute` | Answers `/mcp` for `server`, an `MCPServer` from the `mcp` library, and signs people in from their chat app with OAuth |
| `PageHeaders` | Makes browsers check for a new version on every load, so a deploy shows up on a plain reload, and limits what a page can load |
| `require_secrets` | Stops the app from starting while a secret is empty, except in `DEV_MODE` |

Someone who is signed out sees the sign-in form when they open a page, and anything a page
fetches gets a 401. Signing in returns them to the address they opened. `AccountGate` drops
the parts after its `?` unless `keep_params` names them, so `{"d"}` keeps `?d=abc`.

By default `PageHeaders` allows only the app's own files, with no inline scripts or styles.
Pass `csp` to change that, or set the header on a single response.

## Settings

The kit reads plain environment variables:

| Setting | Meaning |
|---|---|
| `ACCOUNTS_DB` | The file to keep accounts in, which should be in the app's data folder and backed up |
| `PUBLIC_URL` | The app's address, such as `https://example.com/docs` |
| `DEV_MODE` | `1` on a laptop only, which opens an app with no accounts as a test user, person `"1"`; refused unless `PUBLIC_URL` is on this computer |
| `SIGN_IN_*`, `SIGN_OUT_AT` | Optional, for a [shared login](#shared-login) |

If the app isn't at the root of its site, the web server must take the app's path off each
request and send it as `X-Forwarded-Prefix`.

### With npd

[npd](https://github.com/gnatpat/npd) does that and sets the variables from the app's
`npd.toml`:

```toml
[app]
after_install = "setup"         # the link for the first account

[nginx]
path = "/docs/"
strip_prefix = true

[env]
ACCOUNTS_DB = "$NPD_DATA_DIR/accounts.db"
PUBLIC_URL = "$NPD_PUBLIC_URL"

[dev]
start = "env DEV_MODE=1 uv run uvicorn docs.app:app --reload --host 127.0.0.1 --port $PORT"

[backup]
sqlite = ["$NPD_DATA_DIR/accounts.db"]     # and the app's own database

[commands]
setup = "uv run python -m natpat_kit setup"
invite = "uv run python -m natpat_kit invite"
people = "uv run python -m natpat_kit people"
reset = "uv run python -m natpat_kit reset"
remove = "uv run python -m natpat_kit remove"
```

## People

The app has no admins. Whoever can log in to its server manages people, with
`python -m natpat_kit …` or, under npd, `npd run <app> …`:

| Command | What it does |
|---|---|
| `setup` | Prints a link for the first person, if no one has joined yet |
| `invite [name]` | Prints a link for someone new, who has an id from then on |
| `people` | Lists everyone |
| `reset <name>` | Prints a link for someone to get back in with, after forgetting a password or being removed |
| `remove <name>` | Locks someone out on every device, and keeps their data |

A link works once, for 7 days. A name can also be a number, such as `'#2'`.

## Shared login

An app keeps its own passwords by default. With these settings people sign in with an OpenID
Connect provider instead, so one login works for several apps and the app's code doesn't
change. Google, Keycloak and Authelia are examples, and
[natpat-accounts](https://github.com/gnatpat/natpat-accounts) sets up Authelia.

| Setting | Meaning |
|---|---|
| `SIGN_IN_AT` | The provider's address, exactly as it gives it (its "issuer") |
| `SIGN_IN_ID`, `SIGN_IN_SECRET` | The provider's name for this app, and the secret it gave you |
| `SIGN_IN_GROUP` | Optional; only people the provider says are in this group get in |
| `SIGN_IN_ADDS_PEOPLE` | Optional; `1` adds someone new when they first arrive, and without it they need a link from `invite` |
| `SIGN_OUT_AT` | Optional; where signing out goes next, to sign out there too |

Give the provider `<PUBLIC_URL>/login/back` as the address to send people back to. Use
`SIGN_IN_ADDS_PEOPLE` only if the provider decides who may use the app.

The provider only says who someone is. The app still has its own people, with the same
permanent ids, and its own chat app connections.

### Access checks

When someone uses the app, it asks the provider at most once an hour whether they still have
access, and locks them out if they don't. If the provider doesn't answer, they can carry on
for a week.

The app needs a renewal token to ask, and a provider may show the person an "Accept" page
before giving one. They see it the first time they use the app, and not on each device. With a
provider that gives no renewal tokens, people sign in again once a week.

### Switching

Turning a shared login on signs no one out. Each person moves over by opening `login` in a
browser where they are already signed in, if their name is the same in both places. Otherwise
`reset` gives a link that ties them to whoever signs in with it. The app adds no one new until
everyone has moved or been removed, and `people` shows who hasn't moved.

Turning it off brings back the app's own passwords. People keep their ids, and `reset` gives
each of them a link to choose a password.

For a way of signing in other than OpenID Connect, write an `Identity` (`identity.py`).

## Older apps

Apps from before accounts can use these. New apps should use `Accounts`.

- `McpRoute(…, tokens=accounts, old_links=…)` keeps links with a token in them working while
  people reconnect
  - `old_links` is an object with `who(token)`, which returns the person's id or `None`
- `PasswordGate` with `OnePassword("APP_PASSWORD", …)` gives the app one shared password, and
  everyone is person `"me"`
- `McpRoute` with `OneToken("MCP_TOKEN")` gives the connector one token, sent at the end of the
  link (`/mcp/<token>`) or in an `Authorization: Bearer` header

## Contributing

```sh
uv run pytest
```

Each app stays on the version in its `uv.lock`. After pushing a change here, run this in each
app that should get it, then run the app's tests and push:

```sh
uv lock --upgrade-package natpat-kit
```

Code belongs here if it should be the same in every app and one fix should reach them all.
Something only one app needs stays in that app.
