"""Token between this server's containers, made from its own database password (every server has another one)."""
import hashlib
import hmac
import os


def local_token() -> str:
    return hmac.new(os.environ.get("DB_PASSWORD", "").encode(), b"ilmgrid-ha-local", hashlib.sha256).hexdigest()
