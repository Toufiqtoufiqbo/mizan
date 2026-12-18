"""HTTP views for the independent Django REST Framework store API.

The application owns its authentication (Django users + DRF tokens), its
persistence (Django ORM on PostgreSQL) and its authorization rules. It never
imports Mizan.
"""

from __future__ import annotations

import os
import secrets
import time
from typing import Any

from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from store.models import Order

User = get_user_model()
VARIANTS = ("clean", "read", "write", "both")


def _variant() -> str:
    variant = os.environ.get("MIZAN_APP_VARIANT", "clean")
    if variant not in VARIANTS:
        raise RuntimeError(f"unknown variant {variant!r}")
    return variant


def _authenticated(request: Request) -> Any | None:
    user = request.user
    if user is None or not getattr(user, "is_authenticated", False):
        return None
    return user


def _order_json(order: Order) -> dict[str, Any]:
    return {
        "id": order.id,
        "owner_id": order.owner_id,
        "sku": order.sku,
        "quantity": order.quantity,
        "status": order.status,
        "created_at": order.created_at,
    }


def _may_read(order: Order, user: Any) -> bool:
    if _variant() in {"read", "both"}:
        return True
    return order.owner_id == user.username or user.role == "admin"


def _may_write(order: Order, user: Any) -> bool:
    if _variant() in {"write", "both"}:
        return True
    return order.owner_id == user.username or user.role == "admin"


class HealthView(APIView):
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def get(self, request: Request) -> Response:
        return Response({"status": "ok"})


class LoginView(APIView):
    authentication_classes: list[Any] = []
    permission_classes: list[Any] = []

    def post(self, request: Request) -> Response:
        data = request.data if isinstance(request.data, dict) else {}
        username, password = data.get("username"), data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return Response({"error": "username and password are required"}, status=status.HTTP_400_BAD_REQUEST)
        user = User.objects.filter(username=username).first()
        if user is None or not user.check_password(password):
            return Response({"error": "invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)
        token, _created = Token.objects.get_or_create(user=user)
        return Response({"token": token.key, "user_id": user.username})


class MeView(APIView):
    def get(self, request: Request) -> Response:
        user = _authenticated(request)
        if user is None:
            return Response({"error": "unauthenticated"}, status=status.HTTP_401_UNAUTHORIZED)
        return Response({"id": user.username, "role": user.role, "owner_id": user.username})


class OrderListCreateView(APIView):
    def get(self, request: Request) -> Response:
        user = _authenticated(request)
        if user is None:
            return Response({"error": "unauthenticated"}, status=status.HTTP_401_UNAUTHORIZED)
        orders = Order.objects.filter(owner_id=user.username).order_by("created_at")
        return Response({"orders": [_order_json(order) for order in orders]})

    def post(self, request: Request) -> Response:
        user = _authenticated(request)
        if user is None:
            return Response({"error": "unauthenticated"}, status=status.HTTP_401_UNAUTHORIZED)
        data = request.data if isinstance(request.data, dict) else {}
        sku = data.get("sku")
        quantity = data.get("quantity", 1)
        if not isinstance(sku, str) or not sku:
            return Response({"error": "sku is required"}, status=status.HTTP_400_BAD_REQUEST)
        if not isinstance(quantity, int) or isinstance(quantity, bool) or quantity < 1:
            return Response({"error": "quantity must be a positive integer"}, status=status.HTTP_400_BAD_REQUEST)
        order = Order.objects.create(
            id=f"ord-{secrets.token_hex(6)}",
            owner=user,
            sku=sku,
            quantity=quantity,
            status="created",
            created_at=time.time(),
        )
        return Response(_order_json(order), status=status.HTTP_201_CREATED)


class OrderDetailView(APIView):
    def get(self, request: Request, order_id: str) -> Response:
        user = _authenticated(request)
        if user is None:
            return Response({"error": "unauthenticated"}, status=status.HTTP_401_UNAUTHORIZED)
        order = Order.objects.filter(pk=order_id).first()
        if order is None:
            return Response({"error": "order not found"}, status=status.HTTP_404_NOT_FOUND)
        if not _may_read(order, user):
            return Response({"error": "forbidden"}, status=status.HTTP_403_FORBIDDEN)
        return Response(_order_json(order))

    def put(self, request: Request, order_id: str) -> Response:
        user = _authenticated(request)
        if user is None:
            return Response({"error": "unauthenticated"}, status=status.HTTP_401_UNAUTHORIZED)
        order = Order.objects.filter(pk=order_id).first()
        if order is None:
            return Response({"error": "order not found"}, status=status.HTTP_404_NOT_FOUND)
        if not _may_write(order, user):
            return Response({"error": "forbidden"}, status=status.HTTP_403_FORBIDDEN)
        data = request.data if isinstance(request.data, dict) else {}
        new_status = data.get("status")
        if not isinstance(new_status, str) or not new_status:
            return Response({"error": "status is required"}, status=status.HTTP_400_BAD_REQUEST)
        order.status = new_status
        order.save(update_fields=["status"])
        return Response(_order_json(order))
