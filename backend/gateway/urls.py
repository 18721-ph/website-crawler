from django.urls import path, re_path

from . import views

app_name = "gateway"

urlpatterns = [
    # Security boundary — unchanged by the frontend framework.
    path("start", views.start, name="start"),
    path("handoff-required", views.handoff_required, name="handoff_required"),
    # The React SPA serves every other (non-API, non-admin, non-static) route.
    # React Router handles client-side routing. This replaces the former Django
    # landing/investigation/history page-views (kept in views.py until verified).
    re_path(r"^.*$", views.spa_index, name="spa"),
]
