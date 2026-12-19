"""Django ORM models owned by the independent application."""

from __future__ import annotations

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models


class UserManager(BaseUserManager):
    use_in_migrations = True

    def create_user(self, username: str, password: str | None = None, role: str = "user") -> User:
        if not username:
            raise ValueError("username is required")
        user = self.model(username=username, role=role)
        user.set_password(password or "")
        user.save(using=self._db)
        return user


class User(AbstractBaseUser):
    username = models.CharField(max_length=64, primary_key=True, db_column="id")
    role = models.CharField(max_length=16, default="user")
    is_active = models.BooleanField(default=True)

    objects = UserManager()

    USERNAME_FIELD = "username"
    REQUIRED_FIELDS: list[str] = []

    def has_perm(self, perm: str, obj: object = None) -> bool:
        return self.role == "admin"

    def has_module_perms(self, app_label: str) -> bool:
        return True

    def __str__(self) -> str:
        return self.username


class Order(models.Model):
    id = models.CharField(max_length=32, primary_key=True)
    owner = models.ForeignKey(
        "store.User",
        on_delete=models.CASCADE,
        related_name="orders",
        db_column="owner_id",
    )
    sku = models.CharField(max_length=64)
    quantity = models.IntegerField()
    status = models.CharField(max_length=64, default="created")
    created_at = models.FloatField()

    class Meta:
        app_label = "store"
        ordering = ["created_at"]
