"""WSGI entry point for the Django REST Framework fixture."""

from __future__ import annotations

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "store_project.settings")
application = get_wsgi_application()
