"""Freeze source-linked bytes for the two direct native-key helpers."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def source(path):
    raw = (ROOT / path).read_bytes()
    return json.loads(raw), {"path": path, "sha256": hashlib.sha256(raw).hexdigest()}


monitor, monitor_ref = source("vectors/monitor-witness-preflight.json")
live, live_ref = source("vectors/subtree-live-sign.json")
log, log_ref = source("vectors/monitor-key-snapshot.json")
assert monitor["witnessSpkiHex"] == live["witness"]["spkiHex"]
name = monitor["witnessName"].encode("utf-8")
witness_spki = bytes.fromhex(monitor["witnessSpkiHex"])
log_spki = bytes.fromhex(log["correctLogSpkiHex"])
hint_input = b"certconcord/tlog-ml-dsa-87/v1\n" + name + b"\n" + witness_spki
hint = hashlib.sha256(hint_input).digest()[:4]
cases = [
    {"id": "direct-key-hint-public", "operation": "hint", "key": "witness-public", "expected": "VALID"},
    {"id": "direct-key-hint-private", "operation": "hint", "key": "witness-private", "expected": "VALID"},
    {"id": "direct-key-hint-der-config", "operation": "hint", "key": "witness-der-config", "expected": "VALID"},
    {"id": "direct-key-hint-prototype-only", "operation": "hint", "key": "witness-prototype-only", "expected": "NOTE_KEY_SCHEME"},
    {"id": "direct-key-hint-symmetric", "operation": "hint", "key": "symmetric", "expected": "NOTE_KEY_SCHEME"},
    {"id": "direct-key-hint-invalid-name-first", "operation": "hint", "key": "witness-prototype-only", "name": "", "expected": "SUBTREE_NAME"},
    {"id": "direct-key-hint-legacy44", "operation": "hint", "key": "ml-dsa-44", "expected": "NOTE_KEY_SCHEME"},
    {"id": "direct-log-key-public", "operation": "log", "key": "log-public", "expected": "VALID"},
    {"id": "direct-log-key-prototype-only", "operation": "log", "key": "log-prototype-only", "expected": "MONITOR_POLICY"},
    {"id": "direct-log-key-wrong-algorithm", "operation": "log", "key": "witness-public", "expected": "MONITOR_POLICY"},
]
vector = {
    "schemaVersion": 1,
    "profile": "CERTCONCORD-MLDSA87-SUBTREE-v1",
    "sources": [monitor_ref, live_ref, log_ref],
    "nameUtf8Hex": name.hex(),
    "witnessSpkiHex": witness_spki.hex(),
    "witnessSpkiSha256": hashlib.sha256(witness_spki).hexdigest(),
    "hintInputSha256": hashlib.sha256(hint_input).hexdigest(),
    "hintHex": hint.hex(),
    "logSpkiHex": log_spki.hex(),
    "logSpkiSha256": hashlib.sha256(log_spki).hexdigest(),
    "logKeyIDHex": log["logKeyIDHex"],
    "cases": cases,
}
path = ROOT / "vectors/direct-key-brand.json"
path.write_bytes((json.dumps(vector, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
print(f"Wrote {len(cases)} source-linked direct-key cases")
