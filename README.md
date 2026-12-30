# natpat-kit

The code every app on natpat.net needs identically: a password page, a token
check for its MCP connector, and headers for its pages. Apps are deployed with
[npd](https://github.com/gnatpat/npd). It works with FastAPI or plain Starlette.

## Using it

```sh
uv add "natpat-kit @ git+https://github.com/gnatpat/natpat-kit"
```

```python
from natpat_kit import McpRoute, OnePassword, OneToken, PageHeaders, PasswordGate, require_secrets

require_secrets("OTHER_API_KEY")        # any the app needs besides the two below

# The last one added sees a request first.
app.add_middleware(PasswordGate, title="Docs", accent="#0969da",
                   login=OnePassword("APP_PASSWORD", cookie_prefix="docs"),
                   pages={"/"}, keep_params={"d"})
app.add_middleware(PageHeaders)
app.add_middleware(McpRoute, server=mcp, tokens=OneToken("MCP_TOKEN"))
```

Each part works alone. `examples/notes.py` is a whole app you can run.

| Part | What it does |
|---|---|
| `PasswordGate` | Every path needs the password, except those in `open` (`/health`). Signed out, the paths in `pages` (`/` unless you say otherwise) show the login form, and any other gets a plain 401. Signing in returns to the page the link was for, with the parts of its address named in `keep_params`: `{"d"}` keeps `?d=abc`. The cookie lasts a year. |
| `McpRoute` | Answers `/mcp` for `server`, an `MCPServer` from the `mcp` library. The token is the end of the link, `/mcp/<token>`, or an `Authorization: Bearer` header. Also hides the token in the app's log, and logs why a request was refused. |
| `PageHeaders` | Makes browsers check for a new version on every load, so a deploy shows up on a plain reload, and limits what the page can load (`csp`). The default allows only the app's own files and no inline scripts or styles. A response that sets its own header keeps it. |
| `require_secrets` | On the server, refuses to start while a secret is empty, so npd puts the previous version back. Does nothing on a laptop. `OnePassword` and `OneToken` call it themselves. |

With no secrets set, as on a laptop, the site is open but the connector is
closed. To try a connector locally, set any `MCP_TOKEN`.

The app must be made at import or in a `create_app()` factory, not in its
lifespan: uvicorn ignores an error there and serves anyway.

`PasswordGate` works out its public address from nginx's `X-Forwarded-Prefix`,
so the app needs npd's `strip_prefix = true`.

## Several people

`PasswordGate` and `McpRoute` each ask a small object who a request is from.
Write your own to look people up, for example in a database:

```python
class UserLogin:
    cookie_name = "coach_auth"

    def sign_in(self, form): ...    # the cookie value to give them, or None
    def who(self, cookie): ...      # whose cookie this is, or None ("" when there isn't one)

class UserTokens:
    def who(self, token): ...       # whose token this is, or None
```

Whatever `who` returns is `person(request)` in a route, and
`person(ctx.request_context.request)` in an MCP tool. With `OnePassword` and
`OneToken` it is always `"me"`.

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
