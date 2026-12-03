"""Independently recompute direct-key byte claims from frozen source vectors."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
vector_bytes = (ROOT / "vectors/direct-key-brand.json").read_bytes()
assert vector_bytes.endswith(b"\n") and b"\r" not in vector_bytes
vector = json.loads(vector_bytes)
sources = {}
for entry in vector["sources"]:
    raw = (ROOT / entry["path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
    sources[entry["path"]] = json.loads(raw)

monitor = sources["vectors/monitor-witness-preflight.json"]
live = sources["vectors/subtree-live-sign.json"]
log = sources["vectors/monitor-key-snapshot.json"]
name = bytes.fromhex(vector["nameUtf8Hex"])
assert name == monitor["witnessName"].encode("utf-8")
witness_spki = bytes.fromhex(vector["witnessSpkiHex"])
log_spki = bytes.fromhex(vector["logSpkiHex"])
assert witness_spki == bytes.fromhex(monitor["witnessSpkiHex"])
assert witness_spki == bytes.fromhex(live["witness"]["spkiHex"])
assert log_spki == bytes.fromhex(log["correctLogSpkiHex"])
assert hashlib.sha256(witness_spki).hexdigest() == vector["witnessSpkiSha256"]
assert hashlib.sha256(log_spki).hexdigest() == vector["logSpkiSha256"]
assert bytes.fromhex(vector["logKeyIDHex"]) == bytes.fromhex(log["logKeyIDHex"])
assert log_spki.startswith(bytes.fromhex("302a300506032b6570032100"))
assert bytes.fromhex(monitor["mlDsa44SpkiHex"]) != witness_spki
input_bytes = b"certconcord/tlog-ml-dsa-87/v1\n" + name + b"\n" + witness_spki
assert hashlib.sha256(input_bytes).hexdigest() == vector["hintInputSha256"]
assert hashlib.sha256(input_bytes).digest()[:4] == bytes.fromhex(vector["hintHex"])

expected = {
    "direct-key-hint-public": ("hint", "witness-public", "VALID"),
    "direct-key-hint-private": ("hint", "witness-private", "VALID"),
    "direct-key-hint-der-config": ("hint", "witness-der-config", "VALID"),
    "direct-key-hint-prototype-only": ("hint", "witness-prototype-only", "NOTE_KEY_SCHEME"),
    "direct-key-hint-symmetric": ("hint", "symmetric", "NOTE_KEY_SCHEME"),
    "direct-key-hint-invalid-name-first": ("hint", "witness-prototype-only", "SUBTREE_NAME"),
    "direct-key-hint-legacy44": ("hint", "ml-dsa-44", "NOTE_KEY_SCHEME"),
    "direct-log-key-public": ("log", "log-public", "VALID"),
    "direct-log-key-prototype-only": ("log", "log-prototype-only", "MONITOR_POLICY"),
    "direct-log-key-wrong-algorithm": ("log", "witness-public", "MONITOR_POLICY"),
}
cases = {case["id"]: case for case in vector["cases"]}
assert len(cases) == len(vector["cases"]) == len(expected)
for case_id, (operation, key, result) in expected.items():
    case = cases[case_id]
    assert (case["operation"], case["key"], case["expected"]) == (operation, key, result)
    assert case.get("name", monitor["witnessName"]) == ("" if case_id.endswith("name-first") else monitor["witnessName"])
print(f"Verified 2 SPKI byte strings, the four-byte hint, and expectations for {len(cases)} Node cases")
