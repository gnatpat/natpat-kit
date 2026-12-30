"""A small app with everything the kit has: a page behind a password, and a
connector behind a token. From the repo root:

    APP_PASSWORD=pw MCP_TOKEN=tok uv run uvicorn examples.notes:app
"""
from mcp.server import MCPServer
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, PlainTextResponse
from starlette.routing import Route

from natpat_kit import McpRoute, OnePassword, OneToken, PageHeaders, PasswordGate

notes = ["Buy milk"]

server = MCPServer("Notes")


@server.tool(title="Add a note")
def add_note(text: str) -> str:
    """Save a note."""
    notes.append(text)
    return "Saved."


async def home(request):
    return HTMLResponse(f"<!doctype html><title>Notes</title><p>{len(notes)} notes</p>")


async def health(request):
    return PlainTextResponse("ok")


app = Starlette(routes=[Route("/", home), Route("/health", health)])

# The last one added sees a request first.
app.add_middleware(PasswordGate, title="Notes", keep_params={"note"},
                   login=OnePassword("APP_PASSWORD", cookie_prefix="notes"))
app.add_middleware(PageHeaders)
app.add_middleware(McpRoute, server=server, tokens=OneToken("MCP_TOKEN"))
