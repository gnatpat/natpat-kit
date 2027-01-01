# Working on natpat-kit

`README.md` says what each part does. This is what is easy to break.

- **This repo is public and guards private apps.** Never commit a secret, an
  app's data, or a known weakness in a deployed app.
- **Changing a cookie signs people out.** `OnePassword`'s cookie name and salt
  match what the apps issued before the kit; a test holds them.
- **Plain ASGI middleware only**, never `BaseHTTPMiddleware`: it buffers streamed
  responses.
- **When in doubt, refuse.** The app is locked unless `DEV_MODE=1`, no token
  configured means closed, an app without its password doesn't start, and
  `person()` raises rather than guesses.
- **Settings are plain environment variables.** Don't read anything only npd sets:
  an app must be able to move to another host.
- **A person's id never changes and is never given to someone else.** Apps keep it
  on their records.
- **Everything handed out is a row in `keys`, as a hash, with a kind.** Look it up
  by kind, so that one can't stand in for another, and use up a one-time one with
  `take`, in the same `together()` as what it allows.
- **A chat app may renew from two machines at once**, so a replaced renewal token
  works for another minute. ChatGPT does.
- **A good cookie or token isn't enough**: ask `accounts.still_allowed(person)` too, as
  the gate and `McpRoute` do. It may wait for the network, so it is async.
- **A login from somewhere else is its place and subject, never its name.** A name only
  counts with a browser that is already signed in as that person.
- **Signed out is a 401 with a page, never a redirect.** Apps that work offline show their
  saved copy when they see it.
- **Anyone can register as a chat app.** What protects people is `CHAT_APPS`, the
  only places a browser is sent back to: compare scheme and host, never a prefix.
- **Never log or return what was sent as a token or password.** It may be nearly right.
- **Starlette is the only dependency.** `mcp` is imported only once there is a
  connector (`oauth.py` too), so an app without a connector doesn't need it.
- An option used by one app belongs in that app.
- Tests first. Python 3.11 is the oldest supported.
