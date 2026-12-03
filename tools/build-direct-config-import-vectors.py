"""Freeze source-linked DER and native-key import outcomes."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def source(path):
    raw = (ROOT / path).read_bytes()
    return json.loads(raw), {"path": path, "sha256": hashlib.sha256(raw).hexdigest()}


brand, brand_ref = source("vectors/direct-key-brand.json")
monitor, monitor_ref = source("vectors/monitor-witness-preflight.json")
live, live_ref = source("vectors/subtree-live-sign.json")
name = bytes.fromhex(brand["nameUtf8Hex"])
witness = bytes.fromhex(brand["witnessSpkiHex"])
legacy = bytes.fromhex(monitor["mlDsa44SpkiHex"])
assert witness == bytes.fromhex(live["witness"]["spkiHex"])


def sample(value):
    return {"hex": value.hex(), "bytes": len(value),
            "sha256": hashlib.sha256(value).hexdigest()}


samples = {
    "witness": sample(witness),
    "truncated": sample(witness[:-1]),
    "wrongTag": sample(bytes([0x31]) + witness[1:]),
    "empty": sample(b""),
    "legacy44": sample(legacy),
}
hint_input = b"certconcord/tlog-ml-dsa-87/v1\n" + name + b"\n" + witness
cases = [
    {"id": "direct-config-der-valid", "mode": "der", "sample": "witness", "expected": "VALID"},
    {"id": "direct-config-native-public", "mode": "native-public", "sample": "witness", "expected": "VALID"},
    {"id": "direct-config-native-private", "mode": "native-private", "sample": "witness", "expected": "VALID"},
    {"id": "direct-config-der-truncated", "mode": "der", "sample": "truncated", "expected": "NOTE_KEY_SCHEME"},
    {"id": "direct-config-der-wrong-tag", "mode": "der", "sample": "wrongTag", "expected": "NOTE_KEY_SCHEME"},
    {"id": "direct-config-der-empty", "mode": "der", "sample": "empty", "expected": "NOTE_KEY_SCHEME"},
    {"id": "direct-config-name-first", "mode": "der", "sample": "truncated", "name": "", "expected": "SUBTREE_NAME"},
    {"id": "direct-config-legacy44", "mode": "der", "sample": "legacy44", "expected": "NOTE_KEY_SCHEME"},
]
vector = {
    "schemaVersion": 1,
    "profile": brand["profile"],
    "sources": [brand_ref, monitor_ref, live_ref],
    "nameUtf8Hex": name.hex(),
    "hintInputSha256": hashlib.sha256(hint_input).hexdigest(),
    "hintHex": hashlib.sha256(hint_input).digest()[:4].hex(),
    "privatePkcs8Sha256": hashlib.sha256(bytes.fromhex(live["witness"]["pkcs8Hex"])).hexdigest(),
    "samples": samples,
    "cases": cases,
}
(ROOT / "vectors/direct-config-import.json").write_bytes(
    (json.dumps(vector, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
print(f"Wrote {len(samples)} DER byte samples and {len(cases)} direct import cases")
