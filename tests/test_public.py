"""Public acceptance tests for SD-JWT verification."""

from __future__ import annotations

import hashlib

import pytest

from sdjwt import (
    STAGES,
    check_binding,
    check_disclosures,
    check_issuer,
    compile_policy,
    disclosure_digest,
    profile,
    render,
    run_sdjwt,
)

ISS = "https://issuer.example"
AUD = "https://verifier.example"
NONCE = "n" * 32
SALTS = ("c2FsdGEta2V5", "c2FsdGEta2V5Mg", "c2FsdGEta2V5Mw")


def doc(**over):
    raw = {
        "issuer": ISS,
        "audience": AUD,
        "algs": ["ES256"],
        "max_disclosures": 4,
        "required": ["given_name"],
    }
    raw.update(over)
    return {"verifier": raw}


def disclosure(name, value, salt=SALTS[0]):
    return {"salt": salt, "name": name, "value": value}


def pieces():
    return [
        disclosure("given_name", "Alice", SALTS[0]),
        disclosure("family_name", "Smith", SALTS[1]),
        disclosure("birthdate", "1990-01-01", SALTS[2]),
    ]


def issuer_jwt(items):
    return {
        "header": {"alg": "ES256", "typ": "JWT"},
        "payload": {
            "iss": ISS,
            "_sd_alg": "sha256",
            "_sd": [disclosure_digest(item) for item in items],
        },
    }


def binding(items, **over):
    digests = [disclosure_digest(item) for item in items]
    payload = {
        "aud": AUD,
        "nonce": NONCE,
        "iat": 1000,
        "sd_hash": hashlib.sha256("|".join(sorted(digests)).encode("ascii")).hexdigest()[:32],
    }
    payload.update(over)
    return {
        "header": {"alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": "a" * 43, "y": "b" * 43}},
        "payload": payload,
    }


def flow(server_over=None, listed=None, shown=None, bound=None, binding_over=None, now=1000):
    listed_items = listed if listed is not None else pieces()
    shown_items = shown if shown is not None else pieces()
    bound_items = bound if bound is not None else shown_items
    parsed = compile_policy(doc(**(server_over or {})))
    issued = check_issuer(parsed, issuer_jwt(listed_items))
    disclosed = check_disclosures(issued, shown_items)
    proven = check_binding(disclosed, binding(bound_items, **(binding_over or {})), now)
    return render(proven)


def test_disclosure_name_repeats_are_refused():
    twin = disclosure("given_name", "Alice", "c2FsdGEta2V5OQ")
    items = [disclosure("given_name", "Alice", SALTS[0]), twin]
    state = flow(listed=items, shown=items, server_over={"required": ["given_name"]})
    assert state["state"] == "skipped" and state["reason"] == "duplicate"


def test_unlisted_disclosure_is_refused():
    stray = [disclosure("given_name", "Alice", "c2FsdGEta2V5OQ")]
    state = flow(shown=stray, bound=stray)
    assert state["state"] == "skipped" and state["reason"] == "unlisted"
    listed = [disclosure("family_name", "Smith", SALTS[1])]
    assert flow(shown=listed, server_over={"required": ["family_name"]})["state"] == "verified"


def test_every_required_claim_is_checked():
    state = flow(server_over={"required": ["given_name", "family_name"]}, shown=[pieces()[0]])
    assert state["state"] == "skipped" and state["reason"] == "required"
    both = [pieces()[0], pieces()[1]]
    assert flow(server_over={"required": ["given_name", "family_name"]}, shown=both)["state"] == "verified"


def test_binding_audience_must_match_exactly():
    state = flow(binding_over={"aud": AUD.upper()})
    assert state["state"] == "skipped" and state["reason"] == "audience"


def test_render_shape_is_exact():
    state = flow()
    assert state["state"] == "verified" and state["stages"] == list(STAGES)
    assert state["claims"] == {"given_name": "Alice", "family_name": "Smith", "birthdate": "1990-01-01"}
    assert state["disclosed"] == ["given_name", "family_name", "birthdate"]
    assert set(state) == {"state", "stage", "stages", "claims", "holder", "disclosed"}