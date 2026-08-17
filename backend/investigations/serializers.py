from rest_framework import serializers

from .models import AuditLog, Investigation


class InvestigateRequestSerializer(serializers.Serializer):
    url = serializers.CharField(max_length=2048)
    merchant_id = serializers.CharField(max_length=128, required=False, allow_null=True)
    force = serializers.BooleanField(default=False)


class DecisionRequestSerializer(serializers.Serializer):
    decision = serializers.ChoiceField(choices=["approved", "rejected", "escalated"])
    note = serializers.CharField(required=False, allow_null=True, allow_blank=True)


class AuditEventSerializer(serializers.ModelSerializer):
    """One append-only audit row (schema §8) — a read-only projection for the
    per-investigation trail (H3). Never writable: the log is written only via
    AuditLog.record and is immutable at the DATABASE level."""

    class Meta:
        model = AuditLog
        fields = ["id", "action", "officer_id", "source", "detail", "created_at"]
        read_only_fields = fields


# The Investigation model columns exposed by the detail API. Kept separate from
# the serializer's `fields` so the nested `audit_events` (an explicitly-declared
# field) is NOT also listed in read_only_fields — DRF forbids that combination.
_INVESTIGATION_FIELDS = [
    "id",
    "schema_version",
    "officer_id",
    "merchant_id",
    "source",
    "status",
    "failure_reason",
    "created_at",
    "started_at",
    "finished_at",
    "input_url",
    "normalized_url",
    "domain",
    "final_url",
    "ssrf_blocked",
    "redirect_chain",
    "resolved_ips",
    "robots_txt",
    "whois",
    "dns",
    "ssl",
    "subdomains",
    "crawl",
    "tech_stack",
    "risk",
    "cache_hit",
]


class InvestigationSerializer(serializers.ModelSerializer):
    # H3: the FULL append-only audit trail for this investigation, oldest-first
    # (AuditLog.Meta.ordering = ["id"]). Read-only — the frontend's AuditTimeline
    # renders this real feed instead of deriving one from lifecycle timestamps.
    audit_events = AuditEventSerializer(many=True, read_only=True)

    class Meta:
        model = Investigation
        fields = _INVESTIGATION_FIELDS + ["audit_events"]
        read_only_fields = _INVESTIGATION_FIELDS


class InvestigationSummarySerializer(serializers.ModelSerializer):
    score = serializers.SerializerMethodField()
    band = serializers.SerializerMethodField()
    recommendation = serializers.SerializerMethodField()

    class Meta:
        model = Investigation
        fields = ["id", "domain", "input_url", "status", "officer_id",
                  "merchant_id", "created_at", "finished_at",
                  "score", "band", "recommendation"]

    def get_score(self, obj):
        return (obj.risk or {}).get("score")

    def get_band(self, obj):
        return (obj.risk or {}).get("band")

    def get_recommendation(self, obj):
        return (obj.risk or {}).get("recommendation")
