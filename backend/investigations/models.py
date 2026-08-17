"""
Investigation model — the persistent record defined by docs/phase0/investigation-schema.md.

Phase 1 scope: lifecycle fields + attribution + placeholders for module results.
Later phases populate the JSON module fields; they must conform to the schema doc,
which is the contract — not this docstring.
"""

import uuid

from django.db import models


class Investigation(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending"
        RUNNING = "running"
        DONE = "done"
        FAILED = "failed"

    class Source(models.TextChoices):
        # v1: portal handoff only (schema §3) — no direct-access auth path exists.
        PORTAL = "portal"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    schema_version = models.CharField(max_length=8, default="1.5")

    # Attribution — immutable after creation, mirrored to the audit log (Phase 8).
    # officer_id comes from the verified handoff token once Phase 9 lands; until
    # then the API stamps a dev placeholder so the column is NOT NULL from day one.
    officer_id = models.CharField(max_length=128)
    merchant_id = models.CharField(max_length=128, null=True, blank=True)
    source = models.CharField(max_length=16, choices=Source, default=Source.PORTAL)

    # Lifecycle
    status = models.CharField(max_length=16, choices=Status, default=Status.PENDING)
    failure_reason = models.CharField(max_length=255, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    # Phase 2 output (skeleton: stored raw, populated later)
    input_url = models.CharField(max_length=2048)
    normalized_url = models.CharField(max_length=2048, null=True, blank=True)
    # Registrable domain (eTLD+1) of the target — the cache key (Phase 8).
    domain = models.CharField(max_length=255, null=True, blank=True)
    final_url = models.CharField(max_length=2048, null=True, blank=True)
    ssrf_blocked = models.BooleanField(default=False)

    # Module results (Phases 2-7 write these; shapes fixed by the schema doc)
    redirect_chain = models.JSONField(default=list, blank=True)
    resolved_ips = models.JSONField(null=True, blank=True)
    robots_txt = models.JSONField(null=True, blank=True)
    whois = models.JSONField(null=True, blank=True)
    dns = models.JSONField(null=True, blank=True)
    # NOTE (Phase 3): this field shares its name with stdlib `ssl`. Never import
    # it by name into a module that also imports the stdlib module; keep service
    # modules named ssl_service.py (not ssl.py) so absolute imports can't shadow.
    ssl = models.JSONField(null=True, blank=True)
    subdomains = models.JSONField(null=True, blank=True)
    crawl = models.JSONField(null=True, blank=True)
    tech_stack = models.JSONField(null=True, blank=True)
    risk = models.JSONField(null=True, blank=True)

    cache_hit = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["status"]),
            models.Index(fields=["merchant_id"]),
            models.Index(fields=["domain", "status"]),  # cache lookup
        ]
        constraints = [
            # At most one ACTIVE (pending/running) investigation per domain — the
            # DB-level guarantee that closes the concurrent-submission race on the
            # 24h cache (two simultaneous POSTs for a new domain would otherwise
            # each miss the cache and queue a full, duplicate crawl). Partial
            # unique index; works on Postgres and SQLite.
            models.UniqueConstraint(
                fields=["domain"],
                condition=models.Q(status__in=["pending", "running"]),
                name="one_active_investigation_per_domain",
            ),
        ]

    def __str__(self):
        return f"{self.id} {self.input_url} [{self.status}]"


class AuditLog(models.Model):
    """Append-only audit trail (schema §8). Who triggered what, when, from where,
    and the final officer decision. Immutability is enforced at the DATABASE
    level (a BEFORE UPDATE/DELETE trigger, see migration) — not merely by the
    ORM never calling .update()/.delete(), which a shell trivially bypasses.
    Records are written only through `AuditLog.record()`.
    """

    class Action(models.TextChoices):
        CREATED = "created"
        STARTED = "started"
        COMPLETED = "completed"
        FAILED = "failed"
        REPORT_VIEWED = "report_viewed"
        DECISION_RECORDED = "decision_recorded"
        SCORE_PUSHED_TO_PORTAL = "score_pushed_to_portal"
        SSRF_GUARD_TRIPPED = "ssrf_guard_tripped"

    id = models.BigAutoField(primary_key=True)
    investigation = models.ForeignKey(
        Investigation, on_delete=models.PROTECT, related_name="audit_events"
    )
    officer_id = models.CharField(max_length=128)
    action = models.CharField(max_length=32, choices=Action)
    source = models.CharField(max_length=16, default="portal")
    detail = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["investigation", "action"])]

    def __str__(self):
        return f"audit[{self.action}] inv={self.investigation_id} by={self.officer_id}"

    @classmethod
    def record(cls, *, investigation_id, officer_id, action, source="portal", detail=None):
        return cls.objects.create(
            investigation_id=investigation_id, officer_id=officer_id,
            action=action, source=source, detail=detail or {},
        )


class ScoringRuleset(models.Model):
    """Versioned risk-scoring config (risk-scoring-config.md §1). Immutable once
    created — tuning weights means creating version N+1. Exactly one row is
    active; `investigation.risk.ruleset_version` records which one scored it, so
    historical scores stay explainable forever."""

    version = models.PositiveIntegerField(unique=True)
    is_active = models.BooleanField(default=False)
    notes = models.TextField(blank=True, default="")
    bands = models.JSONField()
    recommendations = models.JSONField()
    rules = models.JSONField()
    created_by = models.CharField(max_length=128, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-version"]
        constraints = [
            models.UniqueConstraint(
                fields=["is_active"], condition=models.Q(is_active=True),
                name="only_one_active_ruleset",
            ),
        ]

    def __str__(self):
        return f"ruleset v{self.version}{' (active)' if self.is_active else ''}"

    def as_config(self) -> dict:
        """The dict shape the engine consumes."""
        return {"version": self.version, "bands": self.bands,
                "recommendations": self.recommendations, "rules": self.rules}

    @classmethod
    def active(cls) -> "ScoringRuleset | None":
        return cls.objects.filter(is_active=True).first()
