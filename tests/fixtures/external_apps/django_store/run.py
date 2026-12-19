"""Run the Django REST Framework external fixture on a disposable PostgreSQL database."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VARIANTS = ("clean", "read", "write", "both")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Django DRF store fixture")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--variant", default=None)
    args = parser.parse_args()

    variant = args.variant or os.environ.get("MIZAN_APP_VARIANT", "clean")
    if variant not in VARIANTS:
        raise SystemExit(f"unknown variant {variant!r}; expected one of {VARIANTS}")
    if not os.environ.get("MIZAN_APP_DATABASE_URL"):
        raise SystemExit("MIZAN_APP_DATABASE_URL is required (a PostgreSQL DSN)")
    os.environ["MIZAN_APP_VARIANT"] = variant
    sys.path.insert(0, str(HERE))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "store_project.settings")

    import django

    django.setup()

    from django.core.management import call_command

    call_command("migrate", verbosity=0, interactive=False)

    from store.models import User

    for username, password, role in (
        ("alice", "alice-secret", "user"),
        ("bob", "bob-secret", "user"),
        ("root", "root-secret", "admin"),
    ):
        user = User.objects.filter(pk=username).first()
        if user is None:
            User.objects.create_user(username, password, role=role)
        else:
            changed = []
            if not user.check_password(password):
                user.set_password(password)
                changed.append("password")
            if user.role != role:
                user.role = role
                changed.append("role")
            if changed:
                user.save(update_fields=changed)

    from socketserver import ThreadingMixIn
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

    from django.core.wsgi import get_wsgi_application

    class _Threaded(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    class _Quiet(WSGIRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    application = get_wsgi_application()
    server = make_server(
        "127.0.0.1",
        args.port,
        application,
        server_class=_Threaded,
        handler_class=_Quiet,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
