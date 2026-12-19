"""Django settings for the independent Django REST Framework fixture."""

from __future__ import annotations

import os
from pathlib import Path

from psycopg.conninfo import conninfo_to_dict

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
# Parse the DSN with libpq's own rules. On POSIX, pgserver listens on a Unix
# socket only and encodes it as ``?host=/tmp/...``; parsing the URL by hand
# would silently fall back to 127.0.0.1 and fail to connect on Linux.
_connection = conninfo_to_dict(_database_url)
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": _connection.get("dbname", "postgres"),
        "USER": _connection.get("user", ""),
        "PASSWORD": _connection.get("password", ""),
        "HOST": _connection.get("host", ""),
        "PORT": str(_connection.get("port", "")),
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
