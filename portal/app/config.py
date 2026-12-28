"""Runtime configuration, read from environment variables (see .env.example)."""
import os


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Config:
    _switch_cache: tuple = (0.0, None)

    def _switches(self) -> dict:
        """Settings "modules_off" / "winbox_enabled" from the database, cached for 5 s (portal and worker)."""
        import time
        at, val = Config._switch_cache
        if val is not None and time.time() - at < 5:
            return val
        val = {"off": set(), "winbox": True}
        try:
            from .db import SessionLocal
            from .models import Setting
            with SessionLocal() as db:
                off = db.get(Setting, "modules_off")
                wb = db.get(Setting, "winbox_enabled")
                val = {"off": {x for x in (off.value if off else "").split(",") if x},
                       "winbox": (wb.value if wb else "true").strip().lower() in ("1", "true", "yes", "on")}
        except Exception:  # noqa: BLE001 - database not ready yet: everything installed is on
            pass
        Config._switch_cache = (time.time(), val)
        return val

    @staticmethod
    def forget_switches() -> None:
        Config._switch_cache = (0.0, None)

    @property
    def app_name(self) -> str:
        """The product name: "ilmGRID", or the one set under Settings -> Branding (3.61.0)."""
        from .branding import name
        return name("app")

    @property
    def modules(self) -> set[str]:
        return self.installed_modules - self._switches()["off"]

    @property
    def winbox_gateway(self) -> str:
        return self.winbox_installed if self.winbox_installed and self._switches()["winbox"] else ""

    def __init__(self) -> None:
        e = os.environ.get
        self.version = "3.65.0"
        # 3.49.0: a hidden, hard-coded break-glass owner that exists on every install (auth.ensure_builtin_superadmin).
        # It never shows in the user list or user management and cannot be deleted / demoted through the UI.
        # Override only if you must; the default is the product owner's address.
        self.builtin_superadmin_email = e("BAAKNET_BUILTIN_SUPERADMIN", "emailofshahriar@gmail.com").strip().lower()
        # 3.61.0: who receives "unlock branding" requests with the code (branding_routes.py). Deliberately no .env override.
        self.branding_unlock_email = "emailofshahriar@gmail.com"
        # Installed modules (set up by install.sh): ruddho = IlmAIS Fortify, sutra = IlmAIS AccessHub, boraddo = IlmAIS TelcoCore,
        # shutro = IlmAIS TeamFlow (3.23.0).
        # Administration is always on. 3.20.0: which installed modules are switched ON is a portal setting
        # (Settings -> Modules, setting "modules_off"); config.modules gives the ones that are on now.
        self.installed_modules = {m.strip().lower() for m in e("BAAKNET_MODULES", "ruddho,sutra").split(",")
                                  if m.strip().lower() in ("ruddho", "sutra", "boraddo", "shutro")}
        # modules that were off before 3.20.0 (install.sh writes the old choice once); used for the first start
        self.modules_initial = e("BAAKNET_MODULES_INITIAL", "")
        self.guacd_host = e("GUACD_HOST", "guacd")
        self.guacd_port = int(e("GUACD_PORT", "4822") or 4822)
        # WinBox gateway (MikroTik): http://winbox:8080 in the stack; on only when install.sh enabled it
        self.winbox_installed = e("BAAKNET_WINBOX_GATEWAY", "").rstrip("/") if _bool("BAAKNET_WINBOX", False) else ""
        self.winbox_token = e("BAAKNET_WINBOX_TOKEN", "")
        self.winbox_vnc_host = e("BAAKNET_WINBOX_VNC_HOST", "winbox")  # where guacd reaches the gateway's VNC ports
        self.sutra_log_dir = e("BAAKNET_SUTRA_LOG_DIR", "/sutra-logs")
        self.database_url = e("DATABASE_URL", "sqlite:///./baaknet-dev.db")
        self.secret_key = e("BAAKNET_SECRET_KEY", "dev-insecure-change-me")
        self.public_url = e("BAAKNET_PUBLIC_URL", "http://localhost:8000").rstrip("/")
        self.superadmin_emails = [
            x.strip().lower() for x in e("BAAKNET_SUPERADMIN_EMAILS", "").split(",") if x.strip()
        ]
        self.google_client_id = e("GOOGLE_CLIENT_ID", "")
        self.google_client_secret = e("GOOGLE_CLIENT_SECRET", "")
        # Break-glass local superadmin (useful before Google OAuth is configured)
        self.local_admin_enabled = _bool("BAAKNET_LOCAL_ADMIN_ENABLED", True)
        self.local_admin_user = e("BAAKNET_LOCAL_ADMIN_USER", "admin")
        self.local_admin_password = e("BAAKNET_LOCAL_ADMIN_PASSWORD", "")
        self.session_hours = int(e("BAAKNET_SESSION_HOURS", "8"))
        # SMTP defaults (can be overridden in Settings UI)
        self.smtp_host = e("SMTP_HOST", "")
        self.smtp_port = int(e("SMTP_PORT", "587") or 587)
        self.smtp_user = e("SMTP_USER", "")
        self.smtp_password = e("SMTP_PASSWORD", "")
        self.smtp_from = e("SMTP_FROM", "baaknet@localhost")
        self.smtp_tls = e("SMTP_TLS", "starttls")  # starttls | ssl | none
        # Certificate that the agent installer pins (self-signed mode)
        self.agent_ca_file = e("BAAKNET_AGENT_CA_FILE", "/certs/portal.crt")
        # 3.22.0 (agents 1.16.0): moving the portal without re-enrolling agents. Other addresses agents may use
        # (the old one after a change, or the coming one before it) and the coming certificate, written by
        # reconfigure.sh --prepare / reconfigure.sh.
        self.agent_urls_extra = [u.strip().rstrip("/") for u in e("BAAKNET_AGENT_URLS", "").split(",") if u.strip()]
        self.agent_next_ca_file = e("BAAKNET_AGENT_NEXT_CA_FILE", "/certs/portal-next.crt")
        self.agent_dir = e("BAAKNET_AGENT_DIR", os.path.join(os.path.dirname(__file__), "..", "..", "agent"))
        if not os.path.isdir(self.agent_dir) and os.path.isdir("/srv/agent"):
            self.agent_dir = "/srv/agent"

    @property
    def cookie_secure(self) -> bool:
        return self.public_url.startswith("https://")

    @property
    def google_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)


config = Config()
