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
    args = ap.parse_args()

    migrate()
    with SessionLocal() as db:
        seed_roles(db)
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
