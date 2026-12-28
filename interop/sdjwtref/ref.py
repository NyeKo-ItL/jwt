#!/usr/bin/env python3
"""Bridge to the SD-JWT reference implementation (PyPI "sd-jwt", the
openwallet-foundation-labs/sd-jwt-python library the RFC 9901 authors
maintain). The Go interop tests call it as an independent implementation:

    ref.py issue    issue an SD-JWT          (stdin JSON -> stdout JSON)
    ref.py present  hold and present it      (stdin JSON -> stdout JSON)
    ref.py verify   verify a presentation    (stdin JSON -> stdout JSON)
    ref.py sri      W3C SRI integrity strings (stdin JSON -> stdout JSON)

Keys are JWKs. Claims are plain JSON in which a member named "!sd:<name>"
marks <name> as selectively disclosable and an array element {"!sd": <v>}
marks <v> (the library marks claims with Python wrapper objects, which JSON
cannot carry).

Any failure prints {"error": "..."} and exits 1.
"""

import base64
import hashlib
import json
import sys

from jwcrypto.jwk import JWK
from sd_jwt.common import SDObj
from sd_jwt.holder import SDJWTHolder
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.verifier import SDJWTVerifier


def mark(node):
    """Replace the JSON markers by the library's SDObj wrappers."""
    if isinstance(node, dict):
        if set(node) == {"!sd"}:
            raise ValueError("an {'!sd': ...} marker is only valid as an array element")
        out = {}
        for key, value in node.items():
            if key.startswith("!sd:"):
                out[SDObj(key[4:])] = mark(value)
            else:
                out[key] = mark(value)
        return out
    if isinstance(node, list):
        out = []
        for element in node:
            if isinstance(element, dict) and set(element) == {"!sd"}:
                out.append(SDObj(mark(element["!sd"])))
            else:
                out.append(mark(element))
        return out
    return node


def jwk(value):
    return JWK.from_json(json.dumps(value))


def issue(req):
    issuer = SDJWTIssuer(
        mark(req["claims"]),
        jwk(req["issuer_key"]),
        jwk(req["holder_key"]) if req.get("holder_key") else None,
        sign_alg="ES256",
        add_decoy_claims=bool(req.get("decoys")),
        extra_header_parameters={"typ": req.get("typ", "example+sd-jwt")},
    )
    return {"sd_jwt": issuer.sd_jwt_issuance}


def present(req):
    holder = SDJWTHolder(req["sd_jwt"])
    kwargs = {}
    if req.get("nonce"):
        kwargs = {
            "nonce": req["nonce"],
            "aud": req["aud"],
            "holder_key": jwk(req["holder_key"]),
            "sign_alg": "ES256",
        }
    holder.create_presentation(req["disclose"], **kwargs)
    return {"sd_jwt": holder.sd_jwt_presentation}


def verify(req):
    issuer_key = jwk(req["issuer_key"])
    kwargs = {}
    if req.get("nonce"):
        kwargs = {"expected_aud": req["aud"], "expected_nonce": req["nonce"]}
    verifier = SDJWTVerifier(
        req["sd_jwt"], lambda _iss, _header: issuer_key, **kwargs
    )
    return {"claims": verifier.get_verified_payload()}


def sri(req):
    """Integrity metadata (W3C SRI, as SD-JWT VC section 6 uses it) of each
    base64-encoded document, computed with hashlib alone."""
    out = []
    for doc in req["documents"]:
        raw = base64.b64decode(doc)
        out.append({
            alg: alg + "-" + base64.b64encode(hashlib.new(alg, raw).digest()).decode()
            for alg in ("sha256", "sha384", "sha512")
        })
    return {"integrity": out}


def main():
    commands = {"issue": issue, "present": present, "verify": verify, "sri": sri}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        print(json.dumps({"error": "usage: ref.py issue|present|verify|sri"}))
        sys.exit(1)
    try:
        result = commands[sys.argv[1]](json.load(sys.stdin))
    except Exception as exc:  # noqa: BLE001 - report every failure to the caller
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        sys.exit(1)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
