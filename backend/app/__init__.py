"""SentinelIoT backend package.

``app.create_app`` / ``app.app`` are resolved lazily so importing a sub-module
(for example ``python -m app.ml_engine.train``) never boots the whole web stack.
"""

from __future__ import annotations

from typing import Any


def __getattr__(name: str) -> Any:
    if name in {"create_app", "app"}:
        from app import main

        return getattr(main, name)
    raise AttributeError(f"module 'app' has no attribute {name!r}")
