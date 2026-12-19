"""URL routing for the independent store API."""

from __future__ import annotations

from django.urls import path
from store import views

urlpatterns = [
    path("health", views.HealthView.as_view(), name="health"),
    path("login", views.LoginView.as_view(), name="login"),
    path("me", views.MeView.as_view(), name="me"),
    path("orders", views.OrderListCreateView.as_view(), name="orders"),
    path("orders/<str:order_id>", views.OrderDetailView.as_view(), name="order-detail"),
]
