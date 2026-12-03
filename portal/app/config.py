"""Runtime configuration, read from environment variables (see .env.example)."""
import os


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Config:
    def __init__(self) -> None:
        e = os.environ.get
        self.app_name = "Baak SAL"
        self.version = "3.11.0"
        # Installed modules (install.sh asks): ruddho = Baak Ruddho, sutra = Baakkalap, boraddo = Baak Boraddo. Administration is always on.
        self.modules = {m.strip().lower() for m in e("BAAKNET_MODULES", "ruddho,sutra").split(",")
                        if m.strip().lower() in ("ruddho", "sutra", "boraddo")}
        self.guacd_host = e("GUACD_HOST", "guacd")
        self.guacd_port = int(e("GUACD_PORT", "4822") or 4822)
        # WinBox gateway (MikroTik): http://winbox:8080 in the stack; on only when install.sh enabled it
        self.winbox_gateway = e("BAAKNET_WINBOX_GATEWAY", "").rstrip("/") if _bool("BAAKNET_WINBOX", False) else ""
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
