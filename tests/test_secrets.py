import pytest

from natpat_kit import OnePassword, OneToken, require_secrets


def test_nothing_is_required_on_a_laptop():
    require_secrets("APP_PASSWORD", "MCP_TOKEN")


def test_a_deployed_app_refuses_to_start_naming_every_missing_secret(monkeypatch):
    monkeypatch.delenv("DEV_MODE")
    monkeypatch.setenv("APP_PASSWORD", " \n")
    monkeypatch.setenv("OTHER", "set")
    with pytest.raises(RuntimeError) as e:
        require_secrets("APP_PASSWORD", "MCP_TOKEN", "OTHER")
    assert "without: APP_PASSWORD, MCP_TOKEN." in str(e.value)
    assert "OTHER" not in str(e.value)


def test_a_deployed_app_with_its_secrets_starts(monkeypatch):
    monkeypatch.delenv("DEV_MODE")
    monkeypatch.setenv("APP_PASSWORD", "pw")
    require_secrets("APP_PASSWORD")


@pytest.mark.parametrize("make", [lambda: OnePassword("APP_PASSWORD", cookie_prefix="notes"),
                                  lambda: OneToken("MCP_TOKEN")])
def test_the_login_and_the_token_check_refuse_by_themselves(monkeypatch, make):
    make()
    monkeypatch.delenv("DEV_MODE")
    with pytest.raises(RuntimeError, match="refusing to start"):
        make()


@pytest.mark.parametrize("value", ["", "0", "false", "true"])
def test_only_1_is_dev_mode(monkeypatch, value):
    monkeypatch.setenv("DEV_MODE", value)
    with pytest.raises(RuntimeError, match="refusing to start"):
        require_secrets("APP_PASSWORD")
