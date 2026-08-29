from django.urls import include, path

urlpatterns = [
    path("api/v1/crawler/", include("crawler.urls")),
]
