from django.contrib import admin
from django.urls import include, path

from investigations.views import healthz

urlpatterns = [
    path("admin/", admin.site.urls),
    path("healthz", healthz, name="healthz"),
    path("api/v1/", include("investigations.urls")),
    path("", include("gateway.urls")),
]
