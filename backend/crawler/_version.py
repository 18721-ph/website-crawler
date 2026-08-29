"""
Crawler code-version identity.

Embedded in every result (`crawler_version`) so an operator can verify which
crawler build produced it — long-lived worker processes that loaded stale code
are otherwise invisible (the KLYYR stale-worker incident). An OPERATIONAL
safeguard, not a classification feature.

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
