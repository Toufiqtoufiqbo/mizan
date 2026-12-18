"""App configuration for the independent Django store fixture."""

from __future__ import annotations

from django.apps import AppConfig


class StoreConfig(AppConfig):
    name = "store"
    label = "store"
    verbose_name = "Independent store"
    default_auto_field = "django.db.models.BigAutoField"
