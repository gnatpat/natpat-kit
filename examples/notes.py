"""A small app with everything the kit has: a page people sign in to, and a
connector that ChatGPT and Claude sign them in to. From the repo root:

    export DEV_MODE=1 ACCOUNTS_DB=notes-accounts.db PUBLIC_URL=http://localhost:8000
    uv run uvicorn examples.notes:app

It opens as a local test user. To try it with accounts, open the link from
`uv run python -m natpat_kit setup`.
"""
from collections import defaultdict

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, PlainTextResponse
from starlette.routing import Route

from natpat_kit import AccountGate, Accounts, McpRoute, PageHeaders, person

notes = defaultdict(list)       # each person's own, by their id
accounts = Accounts(cookie_prefix="notes")
server = MCPServer("Notes")


@server.tool(title="Add a note")
def add_note(text: str, ctx: Context) -> str:
    """Save a note."""
    notes[person(ctx.request_context.request)].append(text)
    return "Saved."


async def home(request):
    mine = notes[person(request)]
    return HTMLResponse(f'<!doctype html><title>Notes</title><p>{len(mine)} notes</p>'
                        '<p><a href="account">Account</a></p>')


async def health(request):
    return PlainTextResponse("ok")


app = Starlette(routes=[Route("/", home), Route("/health", health)])

# The last one added sees a request first.
app.add_middleware(AccountGate, accounts=accounts, title="Notes", keep_params={"note"})
app.add_middleware(PageHeaders)
app.add_middleware(McpRoute, server=server, tokens=accounts)
