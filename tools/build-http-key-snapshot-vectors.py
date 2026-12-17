"""Freeze original HTTP wires and key-snapshot decision cases."""

import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def source(path):
    raw = (ROOT / path).read_bytes()
    return json.loads(raw), {"path": path, "sha256": hashlib.sha256(raw).hexdigest()}


def wire(value):
    return {"utf8Hex": value.hex(), "bytes": len(value),
            "sha256": hashlib.sha256(value).hexdigest()}


live, live_ref = source("vectors/subtree-live-sign.json")
add, add_ref = source("vectors/add-checkpoint.json")
monitor, monitor_ref = source("vectors/monitor-witness-preflight.json")
assert add["witness"]["spkiHex"] == live["witness"]["spkiHex"]
assert add["witness"]["name"] == live["witness"]["name"]
add_valid = next(item for item in add["cases"] if item["id"] == "add-extend-7-to-13")
add_other = next(item for item in add["cases"] if item["id"] == "add-extend-13-to-20")
add_stale = next(item for item in add["cases"] if item["id"] == "add-stale-old-size")
sign_request = bytes.fromhex(live["request"]["utf8Hex"])
sign_response = bytes.fromhex(live["frozenResponse"]["utf8Hex"])
sign_bad_response = base64.b64encode(bytes.fromhex(live["badSignatureHex"])) + b"\n"
add_request = bytes.fromhex(add_valid["wireUtf8Hex"])
add_response = bytes.fromhex(add_valid["responseUtf8Hex"])
add_bad_response = bytes.fromhex(add_other["responseUtf8Hex"])
stale_request = bytes.fromhex(add_stale["wireUtf8Hex"])
add_payload = base64.b64decode(add_response.split(b" ", 2)[2].strip(), validate=True)
other_spki = bytearray.fromhex(live["witness"]["spkiHex"])
other_spki[-1] ^= 1
assert len(sign_response) == 6173 and len(add_response) == 6218
assert sign_request == bytes.fromhex(live["request"]["utf8Hex"])
assert hashlib.sha256(add_request).hexdigest() == add_valid["wireSha256"]
cases = [
    {"id": "sign-public-stable", "client": "sign", "key": "public", "expected": "VALID", "posts": 1},
    {"id": "sign-public-inflight", "client": "sign", "key": "public", "mutation": "prototype-after-post", "expected": "VALID", "posts": 1},
    {"id": "sign-private-stable", "client": "sign", "key": "private", "expected": "VALID", "posts": 1},
    {"id": "sign-private-inflight", "client": "sign", "key": "private", "mutation": "prototype-after-post", "expected": "VALID", "posts": 1},
    {"id": "sign-der-before-send", "client": "sign", "key": "der", "expected": "NOTE_KEY_SCHEME", "posts": 0},
    {"id": "sign-der-future-before-key", "client": "sign", "key": "der", "at": 0, "expected": "CHECKPOINT_FUTURE", "posts": 0},
    {"id": "sign-der-other-hint", "client": "sign", "key": "otherDer", "expected": "SUBTREE_WITNESS_KEY", "posts": 0},
    {"id": "sign-legacy44-before-send", "client": "sign", "key": "legacy44", "expected": "SUBTREE_WITNESS_KEY", "posts": 0},
    {"id": "sign-bad-response", "client": "sign", "key": "public", "response": "bad", "expected": "SUBTREE_SIGNATURE", "posts": 1},
    {"id": "sign-bad-url", "client": "sign", "key": "public", "prefix": "bad", "expected": "SUBTREE_HTTP_URL", "posts": 0},
    {"id": "sign-bad-time", "client": "sign", "key": "legacy44", "at": -1, "expected": "CHECKPOINT_TIME", "posts": 0},
    {"id": "sign-name-before-key", "client": "sign", "key": "legacy44", "name": "", "expected": "SUBTREE_WITNESS_KEY", "posts": 0},
    {"id": "sign-request-before-time", "client": "sign", "key": "legacy44", "request": "malformed", "at": -1, "expected": "SUBTREE_REQUEST", "posts": 0},
    {"id": "add-public-stable", "client": "add", "key": "public", "expected": "VALID", "posts": 1},
    {"id": "add-public-inflight", "client": "add", "key": "public", "mutation": "prototype-after-post", "expected": "VALID", "posts": 1},
    {"id": "add-private-stable", "client": "add", "key": "private", "expected": "VALID", "posts": 1},
    {"id": "add-private-inflight", "client": "add", "key": "private", "mutation": "prototype-after-post", "expected": "VALID", "posts": 1},
    {"id": "add-der-200", "client": "add", "key": "der", "expected": "NOTE_KEY_SCHEME", "posts": 1},
    {"id": "add-der-409", "client": "add", "key": "der", "request": "stale", "response": "conflict", "expected": "CONFLICT", "posts": 1},
    {"id": "add-invalid-der", "client": "add", "key": "invalidDer", "expected": "NOTE_KEY_SCHEME", "posts": 0},
    {"id": "add-legacy44", "client": "add", "key": "legacy44", "expected": "ADD_CHECKPOINT_RESPONSE", "posts": 1},
    {"id": "add-bad-response", "client": "add", "key": "public", "response": "bad", "expected": "ADD_CHECKPOINT_SIGNATURE", "posts": 1},
    {"id": "add-bad-409", "client": "add", "key": "public", "request": "stale", "response": "badConflict", "expected": "ADD_CHECKPOINT_CONFLICT_BODY", "posts": 1},
    {"id": "add-bad-url", "client": "add", "key": "public", "prefix": "bad", "at": -1, "expected": "ADD_CHECKPOINT_HTTP_URL", "posts": 0},
    {"id": "add-bad-time", "client": "add", "key": "public", "at": -1, "expected": "ADD_CHECKPOINT_TIME", "posts": 0},
    {"id": "add-name-before-key", "client": "add", "key": "invalidDer", "name": "", "expected": "SUBTREE_NAME", "posts": 0},
]
vector = {
    "schemaVersion": 1,
    "profile": "CERTCONCORD-MLDSA87-SUBTREE-v1",
    "sources": [live_ref, add_ref, monitor_ref],
    "witness": {"name": live["witness"]["name"], "at": live["witness"]["at"],
                "spkiHex": live["witness"]["spkiHex"],
                "otherSpkiHex": other_spki.hex(),
                "privatePkcs8Sha256": hashlib.sha256(bytes.fromhex(live["witness"]["pkcs8Hex"])).hexdigest(),
                "legacy44SpkiHex": monitor["mlDsa44SpkiHex"]},
    "wires": {
        "sign": {"request": wire(sign_request), "malformed": wire(b"invalid\n"), "valid": wire(sign_response),
                 "bad": wire(sign_bad_response)},
        "add": {"request": wire(add_request), "valid": wire(add_response),
                "responseTimestamp": int.from_bytes(add_payload[4:12], "big"),
                "bad": wire(add_bad_response), "stale": wire(stale_request),
                "conflict": wire(b"7\n"), "badConflict": wire(b"07\n")},
    },
    "cases": cases,
}
target = ROOT / "vectors/http-key-snapshot.json"
target.write_bytes((json.dumps(vector, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
print(f"Wrote {len(cases)} HTTP key-snapshot cases and complete request/response wires")
