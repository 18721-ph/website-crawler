from django.urls import path

from . import views

urlpatterns = [
    path("investigate/", views.InvestigateView.as_view(), name="investigate"),
    path("investigations/", views.InvestigationListView.as_view(), name="investigation-list"),
    path("ruleset/", views.RulesetView.as_view(), name="ruleset"),
    path(
        "investigate/<uuid:investigation_id>/",
        views.InvestigationDetailView.as_view(),
        name="investigation-detail",
    ),
    path(
        "investigate/<uuid:investigation_id>/decision/",
        views.DecisionView.as_view(),
        name="investigation-decision",
    ),
]
