"""
Crawler code-version identity (v1.6).

Surfaced on /healthz and embedded in every crawl result so an operator can verify
the API and the Celery worker are running the SAME crawler code — the stale-worker
class of bug (a prefork worker that loaded pre-redesign code at startup and never
reloaded) is otherwise invisible and was the real cause of the reported KLYYR
"regressions". This is an OPERATIONAL safeguard, not a classification feature.

CRAWLER_VERSION is the human-set semantic version; the short git commit (best
effort, read once at import) disambiguates deployments of the same version.
"""

import subprocess
from pathlib import Path

CRAWLER_VERSION = "1.6.0"

_BASE = Path(__file__).resolve().parent.parent  # backend/


def _git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(_BASE), capture_output=True, text=True, timeout=2,
        )
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:
        pass
    return None


_GIT_COMMIT = _git_commit()


def crawler_version() -> str:
    """e.g. '1.6.0+ab12cd3' or '1.6.0' when git isn't available (baked image)."""
    return f"{CRAWLER_VERSION}+{_GIT_COMMIT}" if _GIT_COMMIT else CRAWLER_VERSION
