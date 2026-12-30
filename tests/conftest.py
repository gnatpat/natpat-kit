import pytest


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("NPD_COMMIT", "APP_PASSWORD", "MCP_TOKEN"):
        monkeypatch.delenv(name, raising=False)
