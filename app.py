import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from urllib.parse import urlparse

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from flask import Flask, jsonify, request
from jwt.algorithms import RSAAlgorithm

app = Flask(__name__)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("token-service")

# ─────────────────────────────────────────────
# SECURITY CONFIG (set all of these in Render env vars)
#   API_KEY       : required for /write (fails closed if missing).
#                   If set, also required for /token, /call, /bulk, /jobstatus.
#   DEBUG_SECRET  : required for /debug/on, /debug/off, /debug/scopecheck.
#                   Debug endpoints are disabled if it is not set.
#   EXTRA_ALLOWED_HOSTS : optional, comma-separated extra hosts that
#                   /call, /bulk, /jobstatus, /write may contact
#                   (e.g. a separate bulk file-download host).
# ─────────────────────────────────────────────
API_KEY = os.environ.get("API_KEY", "")
DEBUG_SECRET = os.environ.get("DEBUG_SECRET", "")
DEBUG_MODE = os.environ.get("DEBUG_MODE", "false").lower() == "true"
EXTRA_ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("EXTRA_ALLOWED_HOSTS", "").split(",")
    if h.strip()
}

if not API_KEY:
    logger.warning("API_KEY not set: read endpoints are open and /write is disabled.")


def _safe_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def require_api_key(write=False):
    """Protect an endpoint with the API_KEY (header X-API-Key or ?key=)."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if API_KEY:
                supplied = request.headers.get("X-API-Key") or request.args.get("key", "")
                if not _safe_equals(supplied, API_KEY):
                    return jsonify({"error": "unauthorized"}), 401
            elif write:
                return jsonify({"error": "API_KEY is not configured; write endpoint disabled"}), 503
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def require_debug_secret(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not DEBUG_SECRET:
            return jsonify({"error": "debug endpoints disabled (DEBUG_SECRET not set)"}), 403
        if not _safe_equals(request.args.get("secret", ""), DEBUG_SECRET):
            return jsonify({"error": "unauthorized"}), 403
        return fn(*args, **kwargs)
    return wrapper


# ─────────────────────────────────────────────
# KEYS (Render env vars PRIVATE_KEY / PUBLIC_KEY)
# Paste the full PEM, including BEGIN/END lines.
# ─────────────────────────────────────────────
def clean_pem(env_name):
    raw = os.environ.get(env_name, "").strip().strip('"').strip("'").replace("\\n", "\n")
    m = re.search(r"-----BEGIN ([A-Z ]+)-----(.*?)-----END \1-----", raw, re.S)
    if not m:
        return raw  # wrong format will fail loudly when used
    label = m.group(1)
    body = "".join(m.group(2).split())
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


PRIVATE_KEY = clean_pem("PRIVATE_KEY")
PUBLIC_KEY = clean_pem("PUBLIC_KEY")  # optional: only used for JWKS / match check

KID = "connect4.healow.com"

# ─────────────────────────────────────────────
# FHIR BASE URLS
# ─────────────────────────────────────────────
FHIR_BASE = {
    "prod":    "https://fhir4.eclinicalworks.com/fhir/r4/",
    "sandbox": "https://staging-fhir.ecwcloud.com/fhir/r4/FFBJCD/",
}

# ─────────────────────────────────────────────
# SCOPES
# Every scope requested must be registered for the client_id, otherwise eCW
# rejects the WHOLE token request with invalid_scope. Use
# /debug/scopecheck to find which individual scopes are accepted.
# ─────────────────────────────────────────────
def join_scopes(*parts):
    return " ".join(" ".join(p.split()) for p in parts if p)


SINGLE_READ_SCOPE = (
    "system/AllergyIntolerance.read system/Basic.read system/Binary.read "
    "system/CarePlan.read system/CareTeam.read system/ChargeItem.read system/Condition.read "
    "system/Coverage.read system/Device.read system/DiagnosticReport.read "
    "system/DocumentReference.read system/Encounter.read system/FamilyMemberHistory.read "
    "system/Goal.read system/Immunization.read system/Location.read "
    "system/Media.read system/Medication.read system/MedicationAdministration.read "
    "system/MedicationDispense.read system/MedicationRequest.read system/Observation.read "
    "system/Organization.read system/Patient.read system/Practitioner.read "
    "system/PractitionerRole.read system/Procedure.read system/Provenance.read "
    "system/Questionnaire.read system/QuestionnaireResponse.read system/RelatedPerson.read "
    "system/ServiceRequest.read system/Specimen.read"
)

SANDBOX_SINGLE_READ_SCOPE = (
    "system/AllergyIntolerance.read system/Binary.read "
    "system/CarePlan.read system/CareTeam.read system/Condition.read "
    "system/Coverage.read system/Device.read system/DiagnosticReport.read "
    "system/DocumentReference.read system/Encounter.read "
    "system/Goal.read system/Immunization.read system/Location.read "
    "system/Medication.read system/MedicationAdministration.read "
    "system/MedicationRequest.read system/Observation.read "
    "system/Organization.read system/Patient.read system/Practitioner.read "
    "system/PractitionerRole.read system/Procedure.read system/Provenance.read "
    "system/RelatedPerson.read "
    "system/ServiceRequest.read"
)

SINGLE_CREATE_SCOPE = (
    "system/AllergyIntolerance.create system/ChargeItem.create system/Communication.create "
    "system/Condition.create system/Coverage.create system/DocumentReference.create "
    "system/Encounter.create system/Immunization.create system/MedicationRequest.create "
    "system/MedicationStatement.create system/Observation.create system/Patient.create "
    "system/ServiceRequest.create system/Task.create"
)

SINGLE_UPDATE_SCOPE = (
    "system/Coverage.update system/Encounter.update system/Immunization.update "
    "system/MedicationAdministration.update system/Patient.update system/ServiceRequest.update"
)

SINGLE_DELETE_SCOPE = "system/Coverage.delete system/Organization.delete"

SINGLE_WRITE_SCOPE = join_scopes(SINGLE_CREATE_SCOPE, SINGLE_UPDATE_SCOPE, SINGLE_DELETE_SCOPE)

SINGLE_PROD_SCOPE = SINGLE_READ_SCOPE  # read-only flow stays untouched

BULK_READ_SCOPE = (
    "system/AllergyIntolerance.read system/Binary.read "
    "system/CarePlan.read system/CareTeam.read system/Condition.read "
    "system/Coverage.read system/Device.read system/DiagnosticReport.read "
    "system/DocumentReference.read system/Encounter.read "
    "system/Goal.read system/Group.read system/Immunization.read system/Location.read "
    "system/Media.read system/Medication.read system/MedicationAdministration.read "
    "system/MedicationDispense.read system/MedicationRequest.read system/Observation.read "
    "system/Organization.read system/Patient.read system/Practitioner.read "
    "system/PractitionerRole.read system/Procedure.read system/Provenance.read "
    "system/QuestionnaireResponse.read system/RelatedPerson.read "
    "system/ServiceRequest.read system/Specimen.read"
)

# ─────────────────────────────────────────────
# ENVIRONMENT CONFIG
# ─────────────────────────────────────────────
PROD_TOKEN_URL = "https://oauthserver.eclinicalworks.com/oauth/oauth2/token"
SANDBOX_TOKEN_URL = "https://staging-oauthserver.ecwcloud.com/oauth/oauth2/token"

ENVIRONMENTS = {
    "singleprod": {
        "client_id": "38W1oSu4X_LKOpJEAB-55HwLX9AOdWbNSBkBb1ipdic",
        "token_url": PROD_TOKEN_URL,
        "fhir_base": FHIR_BASE["prod"],
        "scope":     join_scopes(SINGLE_READ_SCOPE, SINGLE_WRITE_SCOPE),
    },
    # Read + create/update/delete. Same client_id as singleprod.
    "singleprodwrite": {
        "client_id": "38W1oSu4X_LKOpJEAB-55HwLX9AOdWbNSBkBb1ipdic",
        "token_url": PROD_TOKEN_URL,
        "fhir_base": FHIR_BASE["prod"],
        "scope":     join_scopes(SINGLE_READ_SCOPE, SINGLE_WRITE_SCOPE),
    },
    "singlesandbox": {
        "client_id": "UIcl857ln1yvzPkygxi9x5QMPEOoEnnJy72-gx2FUSw",
        "token_url": SANDBOX_TOKEN_URL,
        "fhir_base": FHIR_BASE["sandbox"],
        "scope":     join_scopes(SANDBOX_SINGLE_READ_SCOPE),
    },
    # Run /debug/scopecheck?mode=singlesandboxwrite to see which write scopes
    # the sandbox client actually accepts, then trim SINGLE_WRITE_SCOPE here.
    "singlesandboxwrite": {
        "client_id": "UIcl857ln1yvzPkygxi9x5QMPEOoEnnJy72-gx2FUSw",
        "token_url": SANDBOX_TOKEN_URL,
        "fhir_base": FHIR_BASE["sandbox"],
        "scope":     join_scopes(SANDBOX_SINGLE_READ_SCOPE, SINGLE_WRITE_SCOPE),
    },
    "bulkprod": {
        "client_id": "tZ_KYyTqt8ryjWjhZpwEDPkDbxAGhh1KqKyr8c8zQas",
        "token_url": PROD_TOKEN_URL,
        "fhir_base": FHIR_BASE["prod"],
        "scope":     join_scopes(BULK_READ_SCOPE),
    },
    "bulksandbox": {
        "client_id": "0jBDg0uX3WEhhMzFmwqL1PH8LJP5Kx58neJTOWLhHGA",
        "token_url": SANDBOX_TOKEN_URL,
        "fhir_base": FHIR_BASE["sandbox"],
        "scope":     join_scopes(BULK_READ_SCOPE),
    },
}

BULK_MODES = {"bulkprod", "bulksandbox"}
WRITE_MODES = {"singleprodwrite", "singlesandboxwrite"}


# ─────────────────────────────────────────────
# TOKEN CACHE (thread-safe)
# ─────────────────────────────────────────────
_token_cache = {}
_cache_lock = threading.Lock()


def get_cached_token(mode):
    with _cache_lock:
        cached = _token_cache.get(mode)
        if cached and time.time() < cached["expires_at"] - 30:
            return cached["token"]
    return None


def set_cached_token(mode, token, expires_in=300):
    with _cache_lock:
        _token_cache[mode] = {"token": token, "expires_at": time.time() + expires_in}


# ─────────────────────────────────────────────
# JWT CLIENT ASSERTION + ACCESS TOKEN
# ─────────────────────────────────────────────
class TokenError(Exception):
    def __init__(self, status_code, detail):
        super().__init__(f"Token request failed ({status_code}): {detail}")
        self.status_code = status_code
        self.detail = detail


def generate_client_assertion(client_id, token_url):
    now = int(time.time())
    payload = {
        "exp": now + 300,
        "jti": str(uuid.uuid4()),
        "iss": client_id,
        "sub": client_id,
        "aud": token_url,
    }
    headers = {"alg": "RS384", "typ": "JWT", "kid": KID}
    return jwt.encode(payload, PRIVATE_KEY, algorithm="RS384", headers=headers)


def request_token(env, scope, timeout=10):
    """One raw token request to eCW. Returns the httpx response."""
    data = {
        "grant_type":            "client_credentials",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion":      generate_client_assertion(env["client_id"], env["token_url"]),
        "scope":                 scope,
    }
    return httpx.post(env["token_url"], data=data, timeout=timeout)


def get_access_token(mode, scope_override=None):
    # Overrides bypass the cache so tests always hit eCW fresh
    if not scope_override:
        cached = get_cached_token(mode)
        if cached:
            return cached

    env = ENVIRONMENTS[mode]
    resp = request_token(env, scope_override or env["scope"])
    if resp.status_code != 200:
        raise TokenError(resp.status_code, resp.text)

    result = resp.json()
    access_token = result["access_token"]
    if not scope_override:
        set_cached_token(mode, access_token, result.get("expires_in", 300))
    return access_token


# ─────────────────────────────────────────────
# REQUEST HELPERS
# ─────────────────────────────────────────────
def allowed_hosts(mode):
    return {urlparse(ENVIRONMENTS[mode]["fhir_base"]).netloc.lower()} | EXTRA_ALLOWED_HOSTS


def validate_target_url(mode, target_url):
    """Stop the service from sending a bearer token to an arbitrary host."""
    parsed = urlparse(target_url)
    if parsed.scheme != "https" or parsed.netloc.lower() not in allowed_hosts(mode):
        raise ValueError(
            f"url host not allowed for mode '{mode}'. Allowed: {sorted(allowed_hosts(mode))}"
        )


def parse_body(resp):
    ct = resp.headers.get("content-type", "")
    if "json" in ct:
        try:
            return resp.json()
        except ValueError:
            pass
    return resp.text


def forward(method, mode, target_url, accept, body=None, extra_headers=None, timeout=15):
    """Validate the URL, attach a bearer token, send the request, return (resp, elapsed_ms)."""
    validate_target_url(mode, target_url)
    headers = {
        "Authorization": f"Bearer {get_access_token(mode)}",
        "Accept":        accept,
    }
    if extra_headers:
        headers.update(extra_headers)

    kwargs = {}
    if body is not None:
        headers["Content-Type"] = "application/fhir+json"
        kwargs["json"] = body

    start = time.time()
    # follow_redirects is off by default: never replay the token to a redirect target
    resp = httpx.request(method, target_url, headers=headers, timeout=timeout, **kwargs)
    return resp, round((time.time() - start) * 1000)


def result_json(mode, resp, elapsed, include_scope=True):
    out = {
        "mode":             mode,
        "status_code":      resp.status_code,
        "response_ms":      elapsed,
        "location":         resp.headers.get("location"),
        "content_location": resp.headers.get("content-location"),  # bulk job status URL
        "response":         parse_body(resp),
    }
    if include_scope:
        out["fhir_base"] = ENVIRONMENTS[mode]["fhir_base"]
        out["scope"] = ENVIRONMENTS[mode]["scope"]
    return jsonify(out)


def handle_errors(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        except TokenError as e:
            logger.warning("token error: %s", e)
            return jsonify({"error": "token_request_failed",
                            "status_code": e.status_code,
                            "detail": e.detail}), 502
        except httpx.HTTPError as e:
            logger.warning("upstream error: %s", e)
            return jsonify({"error": f"upstream request failed: {e}"}), 502
        except Exception as e:
            logger.exception("unhandled error")
            return jsonify({"error": str(e)}), 500
    return wrapper


def get_mode(default, allowed=None):
    mode = request.args.get("mode", default).lower()
    if mode not in ENVIRONMENTS or (allowed is not None and mode not in allowed):
        valid = sorted(allowed if allowed is not None else ENVIRONMENTS)
        raise ValueError(f"Invalid mode. Choose from: {valid}")
    return mode


def get_url():
    target_url = request.args.get("url")
    if not target_url:
        raise ValueError("Missing 'url' query param")
    return target_url


# ─────────────────────────────────────────────
# PUBLIC: health + JWKS
# ─────────────────────────────────────────────
@app.route("/healthz", methods=["GET"])
def healthz():
    return jsonify({"ok": True})


@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
    try:
        if PUBLIC_KEY.strip():
            pub = serialization.load_pem_public_key(PUBLIC_KEY.encode())
        else:
            pub = serialization.load_pem_private_key(
                PRIVATE_KEY.encode(), password=None
            ).public_key()
        jwk = json.loads(RSAAlgorithm.to_jwk(pub))
        jwk.update({"kid": KID, "alg": "RS384", "use": "sig"})
        return jsonify({"keys": [jwk]})
    except Exception as e:
        return jsonify({"error": str(e)[:120]}), 500


# ─────────────────────────────────────────────
# DEBUG ENDPOINTS
# ─────────────────────────────────────────────
@app.route("/debug/on", methods=["GET"])
@require_debug_secret
def debug_on():
    global DEBUG_MODE
    DEBUG_MODE = True
    return jsonify({"debug_mode": DEBUG_MODE})


@app.route("/debug/off", methods=["GET"])
@require_debug_secret
def debug_off():
    global DEBUG_MODE
    DEBUG_MODE = False
    return jsonify({"debug_mode": DEBUG_MODE})


@app.route("/debug/status", methods=["GET"])
@require_debug_secret
def debug_status():
    info = {
        "debug_mode":         DEBUG_MODE,
        "api_key_configured": bool(API_KEY),
        "private_key_set":    bool(PRIVATE_KEY.strip()),
        "modes":              sorted(ENVIRONMENTS),
    }
    priv = None
    try:
        priv = serialization.load_pem_private_key(PRIVATE_KEY.encode(), password=None)
        info["private_key_parses"] = True
    except Exception as e:
        info["private_key_parses"] = False
        info["private_key_error"] = str(e)[:100]

    if PUBLIC_KEY.strip():
        try:
            pub = serialization.load_pem_public_key(PUBLIC_KEY.encode())
            info["public_key_parses"] = True
            if priv:
                info["public_matches_private"] = (
                    pub.public_numbers() == priv.public_key().public_numbers()
                )
        except Exception as e:
            info["public_key_parses"] = False
            info["public_key_error"] = str(e)[:100]
    return jsonify(info)


# GET /debug/scopecheck?mode=singleprodwrite&secret=...
# Tests every scope of the mode individually and returns the working set.
@app.route("/debug/scopecheck", methods=["GET"])
@require_debug_secret
@handle_errors
def scope_check():
    mode = get_mode("singlesandbox")
    env = ENVIRONMENTS[mode]
    scopes = env["scope"].split()

    def check(scope):
        try:
            r = request_token(env, scope, timeout=15)
            return scope, r.status_code, r.text[:150]
        except httpx.HTTPError as e:
            return scope, 0, str(e)[:150]

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(check, scopes))

    valid = [s for s, code, _ in results if code == 200]
    invalid = [{"scope": s, "status": code, "detail": t} for s, code, t in results if code != 200]
    return jsonify({
        "mode":                 mode,
        "valid_count":          len(valid),
        "invalid":              invalid,
        "working_scope_string": " ".join(valid),
    })


# ─────────────────────────────────────────────
# ENDPOINT 1: GET /token?mode=singleprod
# Optional: &scope=... (only while debug mode is on)
# ─────────────────────────────────────────────
@app.route("/token", methods=["GET"])
@require_api_key()
@handle_errors
def token_only():
    mode = get_mode("singleprod")
    scope_override = request.args.get("scope")

    if scope_override and not DEBUG_MODE:
        return jsonify({"error": "scope override requires debug mode"}), 403

    start = time.time()
    access_token = get_access_token(mode, scope_override)
    return jsonify({
        "mode":         mode,
        "access_token": access_token,
        "scope":        scope_override or ENVIRONMENTS[mode]["scope"],
        "response_ms":  round((time.time() - start) * 1000),
    })


# ─────────────────────────────────────────────
# ENDPOINT 2: GET /call?mode=singleprod&url=...
# Single-patient FHIR read (works with any mode, incl. *write modes)
# ─────────────────────────────────────────────
@app.route("/call", methods=["GET"])
@require_api_key()
@handle_errors
def call_with_token():
    mode = get_mode("singleprod")
    resp, elapsed = forward("GET", mode, get_url(), accept="application/json")
    return result_json(mode, resp, elapsed)


# ─────────────────────────────────────────────
# ENDPOINT 3: GET /bulk?mode=bulkprod&url=...
# Bulk FHIR kick-off (the job URL comes back in "content_location")
# ─────────────────────────────────────────────
@app.route("/bulk", methods=["GET"])
@require_api_key()
@handle_errors
def bulk_call():
    mode = get_mode("bulkprod", BULK_MODES)
    resp, elapsed = forward(
        "GET", mode, get_url(),
        accept="application/fhir+json",
        extra_headers={"Prefer": "respond-async"},
    )
    return result_json(mode, resp, elapsed)


# ─────────────────────────────────────────────
# ENDPOINT 4: GET|DELETE /jobstatus?mode=bulkprod&url=...
# Bulk job status (GET) and job cancel/delete (DELETE)
# ─────────────────────────────────────────────
@app.route("/jobstatus", methods=["GET", "DELETE"])
@require_api_key(write=False)
@handle_errors
def job_status():
    mode = get_mode("bulkprod", BULK_MODES)
    resp, elapsed = forward(
        request.method, mode, get_url(), accept="application/json"
    )
    return result_json(mode, resp, elapsed, include_scope=False)


# ─────────────────────────────────────────────
# ENDPOINT 5: POST|PUT|DELETE /write?mode=singleprodwrite&url=...
# FHIR create / update / delete. Requires API_KEY.
# Example:
#   POST /write?mode=singleprodwrite&url=https://fhir4.eclinicalworks.com/fhir/r4/Observation
#   Header: X-API-Key: <API_KEY>   Body: FHIR JSON
# ─────────────────────────────────────────────
@app.route("/write", methods=["POST", "PUT", "DELETE"])
@require_api_key(write=True)
@handle_errors
def write_call():
    mode = get_mode("singleprodwrite", WRITE_MODES)
    target_url = get_url()

    body = None
    if request.method in ("POST", "PUT"):
        body = request.get_json(silent=True)
        if body is None:
            raise ValueError("Request body must be valid JSON (FHIR resource)")

    resp, elapsed = forward(
        request.method, mode, target_url,
        accept="application/fhir+json", body=body, timeout=20,
    )
    return result_json(mode, resp, elapsed, include_scope=False)


# ─────────────────────────────────────────────
# KEEP-ALIVE (Render free tier)
# ─────────────────────────────────────────────
def keep_alive():
    base = os.environ.get("RENDER_EXTERNAL_URL")
    if not base:
        return
    while True:
        time.sleep(300)
        try:
            httpx.get(f"{base}/healthz", timeout=10)
        except Exception:
            pass


threading.Thread(target=keep_alive, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
