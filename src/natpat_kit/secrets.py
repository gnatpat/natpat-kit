"""Settings and secrets come from the environment."""
from __future__ import annotations

import os


def secret(name: str) -> str:
    """Read each time rather than kept, so there is no stale copy."""
    return os.environ.get(name, "").strip()


def dev_mode() -> bool:
    """DEV_MODE=1, which only the command that runs the app on a laptop sets.
    Without it the app takes itself to be on a server, and stays locked."""
    return secret("DEV_MODE") == "1"


def require_secrets(*names: str) -> None:
    """Refuse to start while any of these is empty, except in DEV_MODE. A deploy
    then fails its health check, instead of running without them.

    Call it while the app is being made, not in its lifespan: uvicorn takes an
    error there to mean "no lifespan support" and serves anyway.
    """
    missing = [name for name in names if not secret(name)]
    if missing and not dev_mode():
        raise RuntimeError("refusing to start without: " + ", ".join(missing) + ". Set each in "
                           "the app's environment (with npd: npd secret set <app> <NAME>), or on "
                           "a laptop set DEV_MODE=1")
