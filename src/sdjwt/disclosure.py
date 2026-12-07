"""SD-JWT verifier: issuer digest check, disclosures and key binding.

Stages advance in order: verifier policy, issuer JWT, disclosure digests,
disclosure admission, key binding, claim render.  A disclosure only counts if
its digest is listed by the issuer and its name was requested, and the binding
hash covers the disclosed set in a canonical order.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid sd jwt"
STAGES = ("parse", "issuer", "digest", "disclose", "binding", "render")
ALGS = ("ES256", "EdDSA")
DIGEST_ALG = "sha256"
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9](/[A-Za-z0-9._~/-]*)?$")
NAME = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
SALT = re.compile(r"^[A-Za-z0-9_-]{8,32}$")
DIGEST = re.compile(r"^[0-9a-f]{32}$")
NONCE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_DISCLOSURES = 8
MAX_REQUIRED = 3
PROOF_MAX = 60
PROOF_SKEW = 5


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verified": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verified": False,
        "reason": reason,
    }


def disclosure_digest(disclosure):
    """Derive the salted digest that the issuer must have listed."""
    body = _exact(disclosure, ("salt", "name", "value"))
    salt = _text(body["salt"], 32, 8)
    if SALT.match(salt) is None:
        _fail()
    name = _text(body["name"], 31, 2)
    if NAME.match(name) is None:
        _fail()
    value = _text(body["value"], 64)
    if any(not 0x20 <= ord(char) <= 0x7E for char in value):
        _fail()
    return hashlib.sha256(
        "{}.{}.{}".format(salt, name, value).encode("ascii")
    ).hexdigest()[:32]


def profile():
    """Report the stage order and the fixed vocabulary of the verifier."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "digest_alg": DIGEST_ALG,
        "disclosures": [1, MAX_DISCLOSURES],
        "required": [1, MAX_REQUIRED],
    }


def compile_policy(document):
    """Validate the verifier policy that shapes every later stage."""
    if not isinstance(document, dict) or set(document) != {"verifier"}:
        _fail()
    raw = _exact(
        document["verifier"],
        ("issuer", "audience", "algs", "max_disclosures", "required"),
    )
    issuer = _text(raw["issuer"], 64)
    if ORIGIN.match(issuer) is None:
        _fail()
    audience = _text(raw["audience"], 64)
    if ORIGIN.match(audience) is None:
        _fail()
    algs = []
    for item in _items(raw["algs"], 1, 2):
        if item not in ALGS or item in algs:
            _fail()
        algs.append(item)
    limit = _int(raw["max_disclosures"], 1, MAX_DISCLOSURES)
    required = []
    for item in _items(raw["required"], 1, MAX_REQUIRED):
        text = _text(item, 31, 2)
        if NAME.match(text) is None or text in required:
            _fail()
        required.append(text)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "audience": audience,
        "algs": algs,
        "max_disclosures": limit,
        "required": required,
    }


def check_issuer(parsed, issuer_jwt):
    """Check the issuer JWT envelope, its identity and its digest list."""
    if parsed.get("state") != "parsed":
        return parsed
    envelope = _object(issuer_jwt, ("header", "payload"))
    head = _exact(envelope["header"], ("alg", "typ"))
    if head["typ"] != "JWT":
        _fail()
    if head["alg"] not in parsed["algs"]:
        _fail()
    payload = _exact(envelope["payload"], ("iss", "_sd_alg", "_sd"))
    if payload["iss"] != parsed["issuer"]:
        return _skip("issuer", "issuer")
    if payload["_sd_alg"] != DIGEST_ALG:
        _fail()
    listed = []
    for item in _items(payload["_sd"], 1, parsed["max_disclosures"]):
        digest = _text(item, 32, 32)
        if DIGEST.match(digest) is None or digest in listed:
            _fail()
        listed.append(digest)
    state = dict(parsed)
    state.update(
        {
            "state": "issued",
            "stage": "issuer",
            "stages": list(STAGES[:2]),
            "listed": listed,
            "alg": head["alg"],
        }
    )
    return state


def check_disclosures(issued, disclosures):
    """Check that every disclosure is listed and no name repeats."""
    if issued.get("state") != "issued":
        return issued
    entries = _items(disclosures, 1, issued["max_disclosures"])
    names = []
    digests = []
    values = {}
    for raw in entries:
        body = _exact(raw, ("salt", "name", "value"))
        digest = disclosure_digest(body)
        if body["name"] in names:
            return _skip("disclose", "duplicate")
        if digest not in issued["listed"]:
            return _skip("disclose", "unlisted")
        names.append(body["name"])
        digests.append(digest)
        values[body["name"]] = body["value"]
    state = dict(issued)
    state.update(
        {
            "state": "disclosed",
            "stage": "disclose",
            "stages": list(STAGES[:4]),
            "names": names,
            "digests": digests,
            "values": values,
        }
    )
    return state


def check_binding(disclosed, binding, now):
    """Check the key binding JWT, including the canonical disclosure hash."""
    if disclosed.get("state") != "disclosed":
        return disclosed
    missing = [name for name in disclosed["required"] if name not in disclosed["names"]]
    if missing:
        return _skip("disclose", "required")
    envelope = _object(binding, ("header", "payload"))
    head = _exact(envelope["header"], ("alg", "jwk"))
    if head["alg"] not in disclosed["algs"]:
        _fail()
    jwk = _exact(head["jwk"], ("kty", "crv", "x", "y"))
    if jwk["kty"] != "EC" or jwk["crv"] != "P-256":
        _fail()
    for name in ("x", "y"):
        if B64.match(_text(jwk[name], 43, 43)) is None:
            _fail()
    body = _exact(envelope["payload"], ("aud", "nonce", "iat", "sd_hash"))
    if body["aud"] != disclosed["audience"]:
        return _skip("binding", "audience")
    stamp = _int(now, 0, 10 ** 9)
    issued = _int(body["iat"], 0, 10 ** 9)
    if issued > stamp + PROOF_SKEW:
        return _skip("binding", "future")
    if issued < stamp - PROOF_MAX:
        return _skip("binding", "stale")
    nonce = _text(body["nonce"], 64, 32)
    if NONCE.match(nonce) is None:
        _fail()
    expected = hashlib.sha256(
        "|".join(sorted(disclosed["digests"])).encode("ascii")
    ).hexdigest()[:32]
    if body["sd_hash"] != expected:
        return _skip("binding", "sd_hash")
    jkt = hashlib.sha256(
        "\n".join([jwk["crv"], jwk["x"], jwk["y"]]).encode("ascii")
    ).hexdigest()[:32]
    state = dict(disclosed)
    state.update(
        {
            "state": "bound",
            "stage": "binding",
            "stages": list(STAGES[:5]),
            "jkt": jkt,
            "now": stamp,
            "claims": dict(disclosed["values"]),
        }
    )
    return state


def render(bound):
    """Render the disclosed claim map in disclosure order."""
    if bound.get("state") != "bound":
        return bound
    claims = {}
    for name in bound["names"]:
        claims[name] = bound["claims"][name]
    return {
        "state": "verified",
        "stage": "render",
        "stages": list(STAGES),
        "claims": claims,
        "holder": "pk_" + bound["jkt"],
        "disclosed": list(bound["names"]),
    }


def run_sdjwt(document, issuer_jwt, disclosures, binding, now):
    """Drive parse, issuer, digest, disclose, binding and render in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        issued = check_issuer(parsed, issuer_jwt)
    except (ValueError, TypeError, KeyError):
        return _rejected("issuer", "malformed_issuer")
    if issued["state"] != "issued":
        return issued
    try:
        disclosed = check_disclosures(issued, disclosures)
    except (ValueError, TypeError, KeyError):
        return _rejected("digest", "malformed_disclosures")
    if disclosed["state"] != "disclosed":
        return disclosed
    try:
        bound = check_binding(disclosed, binding, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("binding", "malformed_binding")
    if bound["state"] != "bound":
        return bound
    return render(bound)