"""
Browser-facing methods of the Chaotic login.

This app is the authority's only client. It decides who is asking:
  * device management: whoever opened a one-time link sent to the user's email;
  * login: the user named by the authority after both proofs verified.
The user is never taken from a request parameter once that is established.

Site config keys: chaotic_api_url, chaotic_api_key.
"""

import hashlib
import json
import secrets

import frappe
import requests
from frappe import _
from frappe.rate_limiter import rate_limit
from frappe.utils import get_url

LINK_SECONDS = 15 * 60
SESSION_SECONDS = 15 * 60
CHALLENGE_SECONDS = 5 * 60
RESEND_SECONDS = 60

# Administrator keeps Frappe's own password login only.
EXCLUDED_USERS = ("Administrator", "Guest")
DEVICE_PURPOSES = ("enroll", "reset")


# -- helpers -----------------------------------------------------------------

def _authority(method, path, payload=None, params=None):
    base = frappe.conf.get("chaotic_api_url")
    key = frappe.conf.get("chaotic_api_key")
    if not base or not key:
        frappe.throw(_("Chaotic login is not configured on this site."))
    try:
        response = requests.request(
            method, base.rstrip("/") + path, json=payload, params=params, timeout=30,
            headers={"X-Chaotic-Key": key, "ngrok-skip-browser-warning": "1"},
        )
        data = response.json()
    except (requests.RequestException, ValueError):
        return {"success": False, "error": "unavailable"}
    if response.status_code >= 400:
        return {"success": False, "error": data.get("error") or "unavailable"}
    return data


def _eligible_user(name):
    """The enabled Frappe user with this name, or None."""
    if not isinstance(name, str) or not name.strip():
        return None
    user = frappe.db.get_value("User", {"name": name.strip(), "enabled": 1}, "name")
    return None if not user or user in EXCLUDED_USERS else user


def _digest(value):
    return hashlib.sha256(str(value or "").encode()).hexdigest()


def _json(value):
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        frappe.throw(_("Invalid request."))


def _answer(challenge_id, proof, public_signals, quote):
    return {
        "challenge_id": str(challenge_id or ""),
        "proof": _json(proof),
        "public_signals": _json(public_signals),
        "quote": _json(quote),
    }


def _session_user(session):
    """The user who confirmed an emailed link, or refuse."""
    user = frappe.cache().get_value("chaotic_session:" + _digest(session), expires=True) if session else None
    if not user or not _eligible_user(user):
        frappe.throw(_("Open the link from your email again."), frappe.PermissionError)
    return user


# -- emailed link ------------------------------------------------------------

@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=10, seconds=60 * 60)
def request_device_link(email=None):
    if isinstance(email, str) and email.strip():
        # In the background, so the response time does not reveal whether the
        # account exists.
        frappe.enqueue(_send_device_link, queue="short", email=email.strip().lower())
    return {"success": True, "message": _("If that account exists, a link has been emailed to it.")}


def _send_device_link(email):
    user = _eligible_user(email)
    if not user:
        return
    cache = frappe.cache()
    recent = "chaotic_sent:" + _digest(user)
    if cache.get_value(recent, expires=True):
        return
    cache.set_value(recent, 1, expires_in_sec=RESEND_SECONDS)

    token = secrets.token_urlsafe(32)
    cache.set_value("chaotic_link:" + _digest(token), user, expires_in_sec=LINK_SECONDS)
    # After "#", the token is not sent to servers or written to their logs.
    url = get_url("/chaotic-devices") + "#token=" + token
    frappe.sendmail(
        recipients=[user],
        subject=_("Manage your sign-in devices"),
        message=(
            _("Use this link within 15 minutes to manage the PCs that can sign in as you.")
            + f' <p><a href="{url}">' + _("Open My devices") + "</a></p>"
            + _("If you did not ask for this, ignore this email.")
        ),
        now=True,
    )


@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=30, seconds=60 * 60)
def confirm_device_link(token=None):
    """Exchange a link (once) for a short device-management session."""
    cache = frappe.cache()
    key = "chaotic_link:" + _digest(token)
    user = cache.get_value(key, expires=True)
    # The delete succeeds for exactly one of two simultaneous requests.
    if not user or not cache.delete(cache.make_key(key)) or not _eligible_user(user):
        frappe.throw(_("This link is invalid or has expired."), frappe.PermissionError)

    session = secrets.token_urlsafe(32)
    cache.set_value("chaotic_session:" + _digest(session), user, expires_in_sec=SESSION_SECONDS)
    return {"success": True, "session": session, "user": user}


# -- device management -------------------------------------------------------

@frappe.whitelist(allow_guest=True, methods=["POST"])
def device_challenge(session=None, purpose=None):
    user = _session_user(session)
    if purpose not in DEVICE_PURPOSES:
        frappe.throw(_("Invalid request."))
    result = _authority("POST", "/api/challenge", {"user": user.lower(), "purpose": purpose})
    if result.get("success"):
        frappe.cache().set_value("chaotic_challenge:" + result["challenge_id"], user,
                                 expires_in_sec=CHALLENGE_SECONDS)
    return result


@frappe.whitelist(allow_guest=True, methods=["POST"])
def device_submit(session=None, purpose=None, challenge_id=None, proof=None,
                  public_signals=None, quote=None, label=None):
    """Enroll or re-enrol a PC, or reset the password."""
    user = _session_user(session)
    if purpose not in DEVICE_PURPOSES:
        frappe.throw(_("Invalid request."))
    if frappe.cache().get_value(f"chaotic_challenge:{challenge_id}", expires=True) != user:
        frappe.throw(_("Please try again."), frappe.PermissionError)
    body = _answer(challenge_id, proof, public_signals, quote)
    body["label"] = str(label or "")[:64]
    return _authority("POST", f"/api/{purpose}", body)


@frappe.whitelist(allow_guest=True, methods=["POST"])
def device_list(session=None):
    user = _session_user(session)
    return _authority("GET", "/api/devices", params={"user": user.lower()})


@frappe.whitelist(allow_guest=True, methods=["POST"])
def device_revoke(session=None, device_id=None):
    user = _session_user(session)
    return _authority("POST", "/api/devices/revoke",
                      {"user": user.lower(), "device_id": str(device_id or "")})


# -- sign in -----------------------------------------------------------------

@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=100, seconds=60 * 60)
def login_challenge(email=None):
    if not isinstance(email, str) or not email.strip():
        frappe.throw(_("Enter your email."))
    # Unknown users get a challenge too; the authority answers uniformly.
    return _authority("POST", "/api/challenge",
                      {"user": email.strip().lower(), "purpose": "login"})


@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=100, seconds=60 * 60)
def login(challenge_id=None, proof=None, public_signals=None, quote=None):
    result = _authority("POST", "/api/login", _answer(challenge_id, proof, public_signals, quote))
    if not result.get("success"):
        return {"success": False, "error": result.get("error", "denied")}

    user = _eligible_user(result.get("user"))
    if not user:
        return {"success": False, "error": "denied"}
    frappe.local.login_manager.login_as(user)
    user_type = frappe.db.get_value("User", {"name": user, "enabled": 1}, "user_type")
    return {"success": True, "redirect": "/me" if user_type == "Website User" else "/app"}


# -- dashboard ---------------------------------------------------------------

@frappe.whitelist()
def get_chaotic_benchmarks():
    frappe.only_for("System Manager")
    return _authority("GET", "/api/benchmarks")


@frappe.whitelist()
def get_chaotic_health():
    frappe.only_for("System Manager")
    return _authority("GET", "/api/health")
