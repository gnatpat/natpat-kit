import pytest


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("ACCOUNTS_DB", "PUBLIC_URL", "APP_PASSWORD", "MCP_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    # As on a laptop. A test of a server unsets it.
    monkeypatch.setenv("DEV_MODE", "1")
