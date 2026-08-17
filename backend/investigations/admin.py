from django.contrib import admin

from .models import AuditLog, Investigation, ScoringRuleset


@admin.register(Investigation)
class InvestigationAdmin(admin.ModelAdmin):
    list_display = ("id", "input_url", "status", "officer_id", "merchant_id", "created_at")
    list_filter = ("status",)
    # Evidence is append-only: admin is read-only; decisions go through the API.
    readonly_fields = [f.name for f in Investigation._meta.fields]

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("id", "created_at", "action", "investigation", "officer_id")
    list_filter = ("action",)
    readonly_fields = [f.name for f in AuditLog._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(ScoringRuleset)
class ScoringRulesetAdmin(admin.ModelAdmin):
    list_display = ("version", "is_active", "created_at", "created_by")
    readonly_fields = [f.name for f in ScoringRuleset._meta.fields]

    def has_delete_permission(self, request, obj=None):
        return False
