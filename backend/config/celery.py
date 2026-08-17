import logging
import os

from celery import Celery
from celery.signals import task_failure

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

app = Celery("crawler")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()

_task_log = logging.getLogger("investigations.celery")


@task_failure.connect
def _log_task_failure(sender=None, task_id=None, exception=None, **_kw):
    """A task that raised uncaught (not the module-isolated errors, which the
    pipeline handles) — a Phase-10 alerting signal for Celery failures."""
    _task_log.error("celery_task_failed", extra={
        "task": getattr(sender, "name", str(sender)),
        "task_id": task_id, "error": str(exception)[:200]})
