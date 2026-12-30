# Working on natpat-kit

`README.md` says what each part does. This is what is easy to break.

- **This repo is public and guards private apps.** Never commit a secret, an
  app's data, or a known weakness in a deployed app.
- **Changing a cookie signs people out.** `OnePassword`'s cookie name and salt
  match what the apps issued before the kit; a test holds them.
- **Plain ASGI middleware only**, never `BaseHTTPMiddleware`: it buffers streamed
  responses.
- **When in doubt, refuse.** No token configured means closed, a deployed app
  without its password doesn't start, and `person()` raises rather than guesses.
- **Never log or return what was sent as a token or password.** It may be nearly right.
- **Starlette is the only dependency.** `mcp` is imported inside `McpRoute`, so an
  app without a connector doesn't need it.
- An option used by one app belongs in that app.
- Tests first. Python 3.11 is the oldest supported.
