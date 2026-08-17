from functools import wraps

from django.shortcuts import redirect

from .auth import SESSION_OFFICER_ID, dev_bypass_officer


def officer_required(view):
    """Page-view guard: no verified officer session ⇒ bounce to the
    handoff-required page. The only way past is a valid handoff token — except
    the DEV-ONLY bypass (dev_bypass_officer), which is subordinate to DEBUG and a
    boot failure otherwise (gateway.E001)."""

    @wraps(view)
    def wrapped(request, *args, **kwargs):
        if not request.session.get(SESSION_OFFICER_ID) and not dev_bypass_officer(request):
            return redirect("gateway:handoff_required")
        return view(request, *args, **kwargs)

    return wrapped
