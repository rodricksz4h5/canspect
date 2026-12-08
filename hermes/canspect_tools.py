"""Hermes handlers for the canspect tools: the package's tools plus Hermes' path rules."""

from __future__ import annotations

import json
from typing import Any, Callable

from canspect.paths import CanSpectError
from canspect.tools import SCHEMAS, call

__all__ = ["SCHEMAS", "handler"]


def _short(text: str, limit: int = 2000) -> str:
    """A message for the agent: Hermes' own messages repeat the path, which can be any length."""
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} characters)"


def _check_read(path: str) -> None:
    """Refuse a path on Hermes' read denylist. A denylist that cannot be consulted refuses."""
    try:
        from agent.file_safety import get_read_block_error  # documented in Hermes' plugin_api.json
    except ImportError:
        return  # not running inside Hermes: no denylist to apply
    try:
        blocked = get_read_block_error(path)
    except Exception as exc:
        blocked = f"Refusing to read {path}: the read denylist check failed ({type(exc).__name__})"
    if blocked:
        raise CanSpectError(_short(str(blocked)))


def _check_write(path: str) -> None:
    """Refuse a path on Hermes' write denylist. A denylist that cannot be consulted refuses."""
    try:
        from agent.file_safety import get_write_denied_error  # documented in Hermes' plugin_api.json
    except ImportError:
        return  # not running inside Hermes: no denylist to apply
    try:
        denied = get_write_denied_error(path, verb="Export")
    except Exception as exc:
        denied = f"Export denied: the write denylist check failed ({type(exc).__name__})"
    if denied:
        raise CanSpectError(_short(str(denied)))


def handler(name: str) -> Callable[..., str]:
    def run(args: dict, **kwargs: Any) -> str:
        try:
            return json.dumps(call(name, args if isinstance(args, dict) else {},
                                   check_read=_check_read, check_write=_check_write), allow_nan=False)
        except CanSpectError as exc:
            return json.dumps({"ok": False, "error": str(exc)})
        except Exception as exc:  # the tool contract is a JSON string, never a raise
            # the type only: an unexpected message could quote a file
            return json.dumps({"ok": False, "error": f"canspect failed unexpectedly ({type(exc).__name__})"})
    run.__name__ = name
    return run
