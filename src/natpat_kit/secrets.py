"""Secrets come from the environment, where npd puts them."""
from __future__ import annotations

import os


def secret(name: str) -> str:
    """Read each time rather than kept, so there is no stale copy."""
    return os.environ.get(name, "").strip()


def require_secrets(*names: str) -> None:
    """On the server, refuse to start while any of these is empty. The deploy
    then fails its health check and npd puts the previous version back.

    "On the server" = NPD_COMMIT is set, which only npd's production unit does.
    Call it while the app is being made, not in its lifespan: uvicorn takes an
    error there to mean "no lifespan support" and serves anyway.
    """
    missing = [name for name in names if not secret(name)]
    if missing and os.environ.get("NPD_COMMIT"):
        raise RuntimeError("refusing to start without: " + ", ".join(missing) + ". Set with: "
                           + "; ".join(f"npd secret set <app> {name}" for name in missing))
