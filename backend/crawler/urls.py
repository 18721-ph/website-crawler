from django.urls import path

from . import views

app_name = "crawler"

urlpatterns = [
    path("inspect/", views.InspectView.as_view(), name="inspect"),
]
