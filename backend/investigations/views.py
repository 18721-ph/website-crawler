"""
Phase 1 API skeleton per docs/phase0/api-contract.md §2.

Binding order of operations (contract §2.1, amended by decision 2026-08-15):

  1. Validate input (request shape + URL normalization — cheap, deterministic,
     no network). Failures → 400 and NO record is created. DELIBERATE: a typo
     is not audit-worthy evidence, and creating rows for garbage input would
     let anyone flood the investigations table with junk.
  2. Create the Investigation record.
  3. Resolve + SSRF check (network I/O, and THE abuse signal worth auditing)
     → on a trip: record flipped to failed, 422 WITH investigation_id.
  4. Queue the Celery chain → 202.

So: 400s never have a record; 422s always do. The SSRF-auditability guarantee
from review fix 6 is preserved because the record exists before step 3.

Auth is a Phase 9 concern (portal JWT handoff). Until then officer_id is a dev
placeholder — this API must not ship outside local/staging without Phase 9.
"""

import logging
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, connections
from django.http import JsonResponse
from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from gateway.auth import current_officer

from .domain_utils import registrable_domain
from .models import AuditLog, Investigation, ScoringRuleset
from .net.guard import (
    DNSResolutionError,
    SSRFBlockedError,
    URLValidationError,
    assert_public_target,
    normalize_url,
)
from .risk.engine import record_decision
from .serializers import (
    DecisionRequestSerializer,
    InvestigateRequestSerializer,
    InvestigationSerializer,
    InvestigationSummarySerializer,
)
from .tasks import run_investigation
from .throttling import InvestigateOfficerThrottle

AUTH_REQUIRED = Response(
    {"error": {"code": "authentication_required",
               "message": "No verified officer session. Start from the portal handoff."}},
    status=status.HTTP_401_UNAUTHORIZED,
)

# Dedicated abuse-signal logger — Phase 10 alerting fires on any event here.
ssrf_log = logging.getLogger("security.ssrf")


def _host(url: str) -> str:
    from urllib.parse import urlsplit
    return registrable_domain(urlsplit(url).hostname or "")


class InvestigateView(APIView):
    # Per-officer admission throttle (security remediation Phase 2), scoped to THIS
    # view only. Runs in DRF's initial() before post(); an unauthenticated caller
    # has no session key and is left for the current_officer gate below (401).
    throttle_classes = [InvestigateOfficerThrottle]

    def post(self, request):
        # The ONLY identity source is the verified handoff session (Phase 9).
        # No placeholder, no DEBUG bypass: no session ⇒ no investigation.
        officer_id, session_merchant = current_officer(request)
        if officer_id is None:
            return AUTH_REQUIRED

        serializer = InvestigateRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(
                {"error": {"code": "invalid_request", "message": "Invalid request body.",
                           "detail": serializer.errors}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        data = serializer.validated_data
        merchant_id = data.get("merchant_id") or session_merchant

        # Step 1 — syntactic validation. No network, no record on failure.
        try:
            normalized = normalize_url(data["url"])
        except URLValidationError as exc:
            return Response(
                {"error": {"code": "invalid_url", "message": str(exc)}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        domain = _host(normalized)

        # Step 1.5 — cache (fix-5): a fresh done investigation for the same
        # registrable domain within the window returns the ORIGINAL id, creates
        # NO new record, and is audited as report_viewed{cache_hit: true}.
        if not data.get("force"):
            cutoff = timezone.now() - timedelta(hours=settings.INVESTIGATION_CACHE_HOURS)
            cached = (Investigation.objects
                      .filter(domain=domain, status=Investigation.Status.DONE,
                              finished_at__gte=cutoff)
                      .order_by("-finished_at").first())
            if cached is not None:
                AuditLog.record(investigation_id=cached.id, officer_id=officer_id,
                                action=AuditLog.Action.REPORT_VIEWED,
                                detail={"cache_hit": True})
                return Response(
                    {"investigation_id": str(cached.id), "status": cached.status,
                     "cache_hit": True},
                    status=status.HTTP_200_OK,
                )

        # Step 1.6 — in-flight dedup (Phase 10 load-test finding): if the same
        # domain is already being investigated, return that in-flight id instead
        # of queuing a duplicate crawl. Applies even with force (force bypasses
        # the DONE cache, not concurrent de-duplication). The fast-path check
        # handles requests milliseconds apart; the DB constraint below closes the
        # truly-simultaneous race.
        active = (Investigation.objects
                  .filter(domain=domain, status__in=[Investigation.Status.PENDING,
                                                      Investigation.Status.RUNNING])
                  .order_by("created_at").first())
        if active is not None:
            return Response(
                {"investigation_id": str(active.id), "status": active.status,
                 "cache_hit": False, "deduplicated": True},
                status=status.HTTP_200_OK,
            )

        # Step 2 — the record exists before anything touches the network. The
        # unique constraint (one active per domain) makes create() raise if a
        # concurrent request won the race in the window above.
        try:
            investigation = Investigation.objects.create(
                officer_id=officer_id,
                merchant_id=merchant_id,
                input_url=data["url"],
                normalized_url=normalized,
                domain=domain,
            )
        except IntegrityError:
            active = (Investigation.objects
                      .filter(domain=domain, status__in=[Investigation.Status.PENDING,
                                                          Investigation.Status.RUNNING])
                      .order_by("created_at").first())
            return Response(
                {"investigation_id": str(active.id) if active else None,
                 "status": active.status if active else "running",
                 "cache_hit": False, "deduplicated": True},
                status=status.HTTP_200_OK,
            )
        AuditLog.record(investigation_id=investigation.id, officer_id=officer_id,
                        action=AuditLog.Action.CREATED,
                        detail={"input_url": data["url"], "domain": domain})

        # Step 3 — resolve + SSRF pre-check (sync, so the officer gets an
        # immediate 422 instead of polling into a failure). The pipeline task
        # re-runs the guard fresh before every actual fetch regardless (fix 8).
        try:
            verdict = assert_public_target(normalized)
        except SSRFBlockedError:
            investigation.status = Investigation.Status.FAILED
            investigation.failure_reason = "ssrf_blocked"
            investigation.ssrf_blocked = True
            investigation.finished_at = timezone.now()
            investigation.save(update_fields=["status", "failure_reason",
                                              "ssrf_blocked", "finished_at"])
            AuditLog.record(investigation_id=investigation.id, officer_id=officer_id,
                            action=AuditLog.Action.SSRF_GUARD_TRIPPED,
                            detail={"normalized_url": normalized})
            ssrf_log.warning("ssrf_guard_tripped", extra={
                "investigation_id": str(investigation.id), "officer_id": officer_id,
                "domain": domain, "phase": "pre_check"})
            return Response(
                {"error": {"code": "ssrf_blocked",
                           "message": "This address points at an internal network "
                                      "and cannot be investigated."},
                 "investigation_id": str(investigation.id)},
                status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )
        except DNSResolutionError:
            investigation.status = Investigation.Status.FAILED
            investigation.failure_reason = "dns_resolution_failed"
            investigation.finished_at = timezone.now()
            investigation.save(update_fields=["status", "failure_reason", "finished_at"])
            return Response(
                {"error": {"code": "unresolvable_host",
                           "message": "The hostname did not resolve; check the URL."},
                 "investigation_id": str(investigation.id)},
                status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )

        investigation.resolved_ips = {
            "hostname": verdict.hostname,
            "addresses": verdict.addresses,
            "resolved_at": timezone.now().isoformat(),
        }
        investigation.save(update_fields=["resolved_ips"])

        # Step 4 — queue the pipeline.
        run_investigation.delay(str(investigation.id))

        return Response(
            {"investigation_id": str(investigation.id),
             "status": investigation.status,
             "cache_hit": False},
            status=status.HTTP_202_ACCEPTED,
        )


class InvestigationDetailView(APIView):
    def get(self, request, investigation_id):
        # Investigations are a SHARED compliance resource (domain cache/dedup hand
        # one officer another's record by design), so any verified officer may read
        # any investigation — but an UNAUTHENTICATED caller may read none. Gate
        # BEFORE the lookup so a missing session returns 401 regardless of whether
        # the id exists (no existence leak; UUID unguessability is not authz).
        officer_id, _ = current_officer(request)
        if officer_id is None:
            return AUTH_REQUIRED
        try:
            # Prefetch the append-only audit trail (H3) so the detail response
            # carries it in one round-trip without an N+1.
            investigation = (Investigation.objects
                             .prefetch_related("audit_events")
                             .get(id=investigation_id))
        except Investigation.DoesNotExist:
            return Response(
                {"error": {"code": "not_found", "message": "Unknown investigation id."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        return Response(InvestigationSerializer(investigation).data)


class InvestigationListView(APIView):
    """Paginated summary history (api-contract §2.3)."""

    def get(self, request):
        # Shared visibility for verified officers only — same gate as the detail
        # view. The list is not officer-scoped (that is the intended shared model);
        # the fix here is purely that an unauthenticated caller may not read it.
        officer_id, _ = current_officer(request)
        if officer_id is None:
            return AUTH_REQUIRED
        qs = Investigation.objects.all()
        merchant_id = request.query_params.get("merchant_id")
        domain = request.query_params.get("domain")
        if merchant_id:
            qs = qs.filter(merchant_id=merchant_id)
        if domain:
            qs = qs.filter(domain=domain)
        try:
            limit = min(int(request.query_params.get("limit", 25)), 100)
            offset = max(int(request.query_params.get("offset", 0)), 0)
        except ValueError:
            return Response(
                {"error": {"code": "invalid_request", "message": "limit/offset must be integers."}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        total = qs.count()
        rows = qs[offset:offset + limit]
        return Response({
            "count": total, "limit": limit, "offset": offset,
            "results": InvestigationSummarySerializer(rows, many=True).data,
        })


class DecisionView(APIView):
    """Record an officer decision (api-contract §2.4). Deferred from Phase 7;
    the engine's record_decision() (note-required-on-override, original score
    immutable) does the work. Decisions are append-only in the audit log."""

    def post(self, request, investigation_id):
        officer_id, _ = current_officer(request)
        if officer_id is None:
            return AUTH_REQUIRED
        try:
            investigation = Investigation.objects.get(id=investigation_id)
        except Investigation.DoesNotExist:
            return Response(
                {"error": {"code": "not_found", "message": "Unknown investigation id."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        if not investigation.risk:
            return Response(
                {"error": {"code": "not_scored",
                           "message": "Investigation has no risk score to decide on yet."}},
                status=status.HTTP_409_CONFLICT,
            )

        serializer = DecisionRequestSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(
                {"error": {"code": "invalid_request", "message": "Invalid request body.",
                           "detail": serializer.errors}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        data = serializer.validated_data
        try:
            updated_risk = record_decision(
                investigation.risk, decision=data["decision"], decided_by=officer_id,
                note=data.get("note"), decided_at=timezone.now().isoformat(),
            )
        except ValueError as exc:
            return Response(
                {"error": {"code": "note_required", "message": str(exc)}},
                status=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )

        investigation.risk = updated_risk
        investigation.save(update_fields=["risk"])
        AuditLog.record(
            investigation_id=investigation.id, officer_id=officer_id,
            action=AuditLog.Action.DECISION_RECORDED,
            detail={"decision": data["decision"],
                    "overrides_recommendation":
                        updated_risk["officer_decision"]["overrides_recommendation"]},
        )
        return Response(InvestigationSerializer(investigation).data)


class RulesetView(APIView):
    """Active scoring ruleset, read-only for officers (api-contract §2.5)."""

    def get(self, request):
        ruleset = ScoringRuleset.active()
        if ruleset is None:
            return Response(
                {"error": {"code": "no_ruleset", "message": "No active scoring ruleset."}},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(ruleset.as_config() | {"notes": ruleset.notes})


def healthz(request):
    """Liveness per api-contract.md §2.5: db, redis, celery."""
    checks = {}

    try:
        connections["default"].ensure_connection()
        checks["db"] = "ok"
    except Exception:
        checks["db"] = "error"

    try:
        import redis as redis_lib

        redis_lib.Redis.from_url(
            settings.REDIS_URL, socket_connect_timeout=2, socket_timeout=2
        ).ping()
        checks["redis"] = "ok"
    except Exception:
        checks["redis"] = "error"

    if settings.CELERY_TASK_ALWAYS_EAGER:
        checks["celery"] = "eager"
    else:
        try:
            from config.celery import app as celery_app

            replies = celery_app.control.ping(timeout=1.0)
            checks["celery"] = "ok" if replies else "no_workers"
        except Exception:
            checks["celery"] = "error"

    healthy = all(v in ("ok", "eager") for v in checks.values())

    # Crawler code-version identity (v1.6 stale-worker safeguard). Informational —
    # a version mismatch does NOT flip liveness (that would flap deploys), but it
    # is surfaced so an operator can spot a worker running a stale build.
    from ._version import crawler_version

    checks["crawler_version"] = crawler_version()
    if not settings.CELERY_TASK_ALWAYS_EAGER:
        try:
            from .tasks import report_crawler_version

            worker_ver = report_crawler_version.apply_async(expires=5).get(
                timeout=3, propagate=True)
            checks["worker_crawler_version"] = worker_ver
            checks["crawler_version_match"] = (
                "ok" if worker_ver == checks["crawler_version"] else "mismatch")
        except Exception:
            checks["worker_crawler_version"] = "unknown"
            checks["crawler_version_match"] = "unknown"

    return JsonResponse(checks, status=200 if healthy else 503)
