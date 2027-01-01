"""The look and the headers of the kit's own pages."""
from __future__ import annotations

import html
import re
from urllib.parse import parse_qs

from starlette.requests import HTTPConnection, Request
from starlette.responses import HTMLResponse

# The pages' own style is inline; they need nothing else.
CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
       "base-uri 'none'; frame-ancestors 'none'")
# nginx sends the app's public path, such as "/docs/". It ends up in forms,
# cookies and redirects, so only a plain path will do.
_PREFIX = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*")


def public_prefix(request: HTTPConnection) -> str:
    raw = request.headers.get("x-forwarded-prefix") or "/"
    raw = raw if raw.endswith("/") else raw + "/"
    return raw if _PREFIX.fullmatch(raw) else "/"


async def read_form(request: Request) -> dict[str, str]:
    sent = parse_qs((await request.body()).decode("utf-8", errors="replace"))
    return {name: values[0] for name, values in sent.items()}


def page(title: str, accent: str, body: str, *, status: int = 200,
         leaves: bool = False) -> HTMLResponse:
    """`body` is HTML, already escaped. `leaves` is for a form whose answer sends
    the browser to another site, which a browser counts as part of the form."""
    csp = CSP if leaves else CSP + "; form-action 'self'"
    return HTMLResponse(
        _PAGE.format(title=html.escape(title), accent=accent, body=body), status_code=status,
        headers={"Content-Security-Policy": csp, "Cache-Control": "no-cache",
                 "Referrer-Policy": "no-referrer"})


def error(message: str) -> str:
    return f'<p class="error" role="alert">{html.escape(message)}</p>' if message else ""


_PAGE = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{title}</title>
    <style>
      :root {{ color-scheme: light dark; }}
      body {{ margin: 0; min-height: 100vh; display: grid; place-items: center;
        background: light-dark(#f6f7f8, #16181b); color: light-dark(#1f2328, #e6e8eb);
        font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }}
      main {{ width: min(360px, calc(100vw - 32px)); box-sizing: border-box; padding: 24px;
        margin: 16px 0; background: light-dark(#fff, #1e2125);
        border: 1px solid light-dark(#d9dde2, #33383e); border-radius: 10px; }}
      h1 {{ margin: 0 0 16px; font-size: 18px; }}
      h2 {{ margin: 28px 0 8px; font-size: 15px; }}
      p {{ margin: 0 0 12px; font-size: 14px; }}
      code {{ overflow-wrap: anywhere; user-select: all; }}
      a {{ color: inherit; }}
      label {{ display: block; margin-bottom: 6px; font-size: 14px; }}
      input, button {{ box-sizing: border-box; width: 100%; font: inherit; border-radius: 6px; }}
      input {{ padding: 10px 12px; margin-bottom: 12px;
        border: 1px solid light-dark(#c3c9d0, #4a5058); background: transparent; color: inherit; }}
      button {{ padding: 10px; border: 0; cursor: pointer; background: {accent}; color: #fff;
        font-weight: 600; }}
      a.button {{ display: block; box-sizing: border-box; width: 100%; padding: 10px;
        border-radius: 6px; background: {accent}; color: #fff; font-weight: 600;
        text-align: center; text-decoration: none; }}
      button.quiet {{ margin-top: 8px; background: transparent; color: inherit;
        border: 1px solid light-dark(#c3c9d0, #4a5058); font-weight: 400; }}
      .row {{ display: flex; align-items: center; justify-content: space-between; gap: 12px;
        margin-bottom: 8px; font-size: 14px; }}
      .row button {{ width: auto; margin: 0; padding: 6px 10px; }}
      .error {{ color: light-dark(#b42318, #ff8a7a); }}
      .done {{ color: light-dark(#1a7f37, #6fdd8b); }}
    </style>
  </head>
  <body>
    <main>
{body}
    </main>
  </body>
</html>
"""
