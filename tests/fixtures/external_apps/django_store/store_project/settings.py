"""Django settings for the independent Django REST Framework fixture."""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = "django-insecure-mizan-external-fixture-not-a-secret"
DEBUG = False
ALLOWED_HOSTS = ["127.0.0.1", "localhost", "testserver"]
APPEND_SLASH = False

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
    "rest_framework.authtoken",
    "store.apps.StoreConfig",
]

AUTH_USER_MODEL = "store.User"

MIDDLEWARE: list[str] = []

ROOT_URLCONF = "store_project.urls"
TEMPLATES: list[dict[str, object]] = []
WSGI_APPLICATION = "store_project.wsgi.application"

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["store.authentication.BearerTokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],
    "UNAUTHENTICATED_USER": None,
}

_database_url = os.environ.get("MIZAN_APP_DATABASE_URL", "")
if not _database_url:
    raise RuntimeError("MIZAN_APP_DATABASE_URL is required")
_parts = urlsplit(_database_url)
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": unquote(_parts.path.lstrip("/")),
        "USER": unquote(_parts.username or ""),
        "PASSWORD": unquote(_parts.password or ""),
        "HOST": _parts.hostname or "127.0.0.1",
        "PORT": str(_parts.port or 5432),
        "CONN_MAX_AGE": 0,
    }
}

LANGUAGE_CODE = "en-us"
# Never issue SET TIME ZONE during connection setup: pgserver builds expose
# different server defaults across platforms (GMT/UTC), and Django's bound
# SET TIME ZONE parameter fails on some psycopg/PostgreSQL combinations.
TIME_ZONE = None
USE_I18N = False
USE_TZ = False
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
