"""What every natpat.net app needs identically. See README.md."""
from natpat_kit.accounts import Accounts
from natpat_kit.gate import AccountGate
from natpat_kit.headers import STRICT_CSP, PageHeaders
from natpat_kit.login import Login, OnePassword, PasswordGate
from natpat_kit.mcp import McpRoute, OneToken, Tokens
from natpat_kit.people import person
from natpat_kit.secrets import require_secrets

__all__ = ["STRICT_CSP", "AccountGate", "Accounts", "Login", "McpRoute", "OnePassword",
           "OneToken", "PageHeaders", "PasswordGate", "Tokens", "person", "require_secrets"]
