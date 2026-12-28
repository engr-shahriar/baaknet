"""Per-user page settings (3.9.0), stored as JSON in users.prefs_json: {"<key>": <value>, ...}.

Used by IlmAIS TelcoCore's Search & book page for the column order ("boraddo_cols": {"order": [...], "hidden": [...]}).
"""
from __future__ import annotations

import json

from .models import User


def get_pref(user: User, key: str, default=None):
    try:
        data = json.loads(user.prefs_json or "{}")
    except ValueError:
        return default
    return data.get(key, default) if isinstance(data, dict) else default


def set_pref(user: User, key: str, value) -> None:
    """Set (or with value None remove) one setting; the caller commits."""
    try:
        data = json.loads(user.prefs_json or "{}")
        data = data if isinstance(data, dict) else {}
    except ValueError:
        data = {}
    if value is None:
        data.pop(key, None)
    else:
        data[key] = value
    user.prefs_json = json.dumps(data)
