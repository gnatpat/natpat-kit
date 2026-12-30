"""Headers for the app's pages and files."""
from __future__ import annotations

from starlette.datastructures import MutableHeaders

# The page loads things only from its own site, runs no inline scripts or
# styles, and can't be shown inside another site.
STRICT_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
              "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")


class PageHeaders:
    """Adds three headers to any response that doesn't set its own.

    "no-cache" lets a browser keep its copy but makes it check first, so a
    phone picks up a deploy on a plain reload instead of running old
    JavaScript. `csp` limits what the page can load; None sends no policy.
    """

    def __init__(self, app, *, csp: str | None = STRICT_CSP) -> None:
        self.app = app
        self.headers = {"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"}
        if csp:
            self.headers["Content-Security-Policy"] = csp

    async def __call__(self, scope, receive, send) -> None:
        async def with_headers(message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in self.headers.items():
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, with_headers if scope["type"] == "http" else send)
