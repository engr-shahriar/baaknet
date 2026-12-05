"""Admin CLI (run inside the portal container):

  docker compose exec portal python -m app.cli create-superadmin --email ops@example.com --name "Ops"
  docker compose exec portal python -m app.cli set-password --email ops@example.com
  docker compose exec portal python -m app.cli list-users
"""
import argparse
import getpass
import sys

from sqlalchemy import select

from .db import SessionLocal
from .core import audit
from .migrate import migrate
from .models import User
from .passwords import hash_password, password_problem
from .rbac import seed_roles


def ask_password(args) -> str:
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        pw = getpass.getpass("New password: ")
        if pw != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
    problem = password_problem(pw)
    if problem:
        sys.exit(problem)
    return pw


def mail_test(db, to: str, send: bool) -> int:
    """Walk through DNS, TCP, EHLO, TLS, AUTH, MAIL FROM and RCPT TO and say where it fails."""
    import socket
    import smtplib
    import ssl
    from email.utils import parseaddr

    from .core import get_int, get_setting, smtp_send
    from .models import EmailOutbox
    host = get_setting(db, "smtp_host").strip()
    port = get_int(db, "smtp_port", 587)
    mode = (get_setting(db, "smtp_tls") or "starttls").strip().lower()
    user, pwd = get_setting(db, "smtp_user").strip(), get_setting(db, "smtp_password")
    helo = get_setting(db, "smtp_helo").strip() or socket.getfqdn()
    sender = parseaddr(get_setting(db, "smtp_from") or "")[1] or "baaknet@localhost"
    print(f"Settings: host={host or '(empty)'} port={port} security={mode} helo={helo} "
          f"user={user or '(none)'} password={'set' if pwd else 'empty'} from={sender}")
    if not host:
        print("FAIL: SMTP host is empty (Settings -> Email / SMTP).")
        return 1
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)})
        print(f"OK   DNS: {host} -> {', '.join(ips)}")
    except OSError as exc:
        print(f"FAIL DNS: cannot resolve {host}: {exc}")
        return 1
    try:
        probe = socket.create_connection((ips[0], port), timeout=10)
        src = probe.getsockname()[0]
        probe.close()
        print(f"OK   TCP: connected to {ips[0]}:{port} from {src} (container address; the mail server sees "
              f"the Docker host's IP, see 'ip route get {ips[0]}' on the host)")
    except OSError as exc:
        print(f"FAIL TCP: {ips[0]}:{port}: {exc}  -> wrong port, firewall, or nothing listening")
        return 1
    ctx = ssl.create_default_context()
    try:
        s = (smtplib.SMTP_SSL(host, port, local_hostname=helo, timeout=20, context=ctx) if mode == "ssl"
             else smtplib.SMTP(host, port, local_hostname=helo, timeout=20))
        s.set_debuglevel(1)
        code, msg = s.ehlo()
        print(f"{'OK  ' if code == 250 else 'FAIL'} EHLO {helo}: {code} {msg.decode(errors='replace').splitlines()[0]}")
        if mode == "starttls":
            code, msg = s.starttls(context=ctx)
            s.ehlo()
            print(f"OK   STARTTLS: {code}")
        if user:
            s.login(user, pwd)
            print("OK   AUTH: login accepted")
        code, msg = s.mail(sender)
        print(f"{'OK  ' if code == 250 else 'FAIL'} MAIL FROM {sender}: {code} {msg.decode(errors='replace')}")
        code, msg = s.rcpt(to)
        text = msg.decode(errors="replace")
        print(f"{'OK  ' if code in (250, 251) else 'FAIL'} RCPT TO {to}: {code} {text}")
        s.rset()
        s.quit()
    except (smtplib.SMTPException, OSError) as exc:
        print(f"FAIL SMTP: {exc}")
        return 1
    if code not in (250, 251):
        if "relay" in text.lower():
            print("\n=> The mail server refuses to RELAY for this server's IP address. Ask the mail admin to add the "
                  "Baak SHOILI server's IP to the allowed relay clients (Postfix: mynetworks), or set an SMTP user and "
                  "password. The From address does not matter.")
        return 1
    print("\nAll SMTP steps passed.")
    if send:
        try:
            smtp_send(db, [to], "[Baak SHOILI] mail-test", "Test email from baaknet-admin.sh mail-test.")
            print(f"OK   test email sent to {to}")
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL send: {exc}")
            return 1
    for row in db.scalars(select(EmailOutbox).where(EmailOutbox.status != "sent").order_by(EmailOutbox.id.desc())
                          .limit(5)):
        print(f"outbox #{row.id} {row.status} attempts={row.attempts}: {row.subject[:60]} | {row.last_error[:160]}")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-superadmin", help="create (or promote) a local password superadmin")
    c.add_argument("--email", required=True)
    c.add_argument("--name", default="")
    c.add_argument("--password-stdin", action="store_true")
    s = sub.add_parser("set-password", help="set / reset a user's local password")
    s.add_argument("--email", required=True)
    s.add_argument("--password-stdin", action="store_true")
    sub.add_parser("list-users")
    m = sub.add_parser("mail-test", help="check SMTP step by step with the portal's settings")
    m.add_argument("--to", required=True, help="recipient address")
    m.add_argument("--send", action="store_true", help="also send a real test email")
    args = ap.parse_args()

    migrate()
    with SessionLocal() as db:
        seed_roles(db)
        if args.cmd == "mail-test":
            sys.exit(mail_test(db, args.to.strip(), args.send))
        if args.cmd == "list-users":
            for u in db.scalars(select(User).order_by(User.email)):
                print(f"{u.email:40} super={'yes' if (u.is_superadmin or u.superadmin_granted) else 'no ':3} "
                      f"password={'yes' if u.password_hash else 'no '} active={u.is_active} "
                      f"role={u.role.name if u.role else '-'}")
            return
        email = args.email.strip().lower()
        if "@" not in email:
            sys.exit("Use an email address as the login name.")
        user = db.scalar(select(User).where(User.email == email))
        if args.cmd == "set-password" and user is None:
            sys.exit(f"No user {email}.")
        pw = ask_password(args)
        if user is None:
            user = User(email=email, name=args.name or email, is_active=True, created_by="cli")
            db.add(user)
        if args.cmd == "create-superadmin":
            user.superadmin_granted = True
            user.is_superadmin = True
            user.is_active = True
            if args.name:
                user.name = args.name
        user.password_hash = hash_password(pw)
        audit(db, "cli", args.cmd, email)
        db.commit()
        print(f"OK: {email} {'is a superadmin with' if args.cmd == 'create-superadmin' else 'has'} a local password.")


if __name__ == "__main__":
    main()
