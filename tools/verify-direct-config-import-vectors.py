"""Independently reconstruct DER bytes, experimental hint and case expectations."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
raw = (ROOT / "vectors/direct-config-import.json").read_bytes()
assert raw.endswith(b"\n") and b"\r" not in raw
vector = json.loads(raw)
sources = {}
for entry in vector["sources"]:
    data = (ROOT / entry["path"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == entry["sha256"]
    sources[entry["path"]] = json.loads(data)
brand = sources["vectors/direct-key-brand.json"]
monitor = sources["vectors/monitor-witness-preflight.json"]
live = sources["vectors/subtree-live-sign.json"]
name = bytes.fromhex(vector["nameUtf8Hex"])
assert name == bytes.fromhex(brand["nameUtf8Hex"])
witness = bytes.fromhex(brand["witnessSpkiHex"])
legacy = bytes.fromhex(monitor["mlDsa44SpkiHex"])
assert witness == bytes.fromhex(live["witness"]["spkiHex"])
assert hashlib.sha256(bytes.fromhex(live["witness"]["pkcs8Hex"])).hexdigest() == vector["privatePkcs8Sha256"]
expected_samples = {
    "witness": witness,
    "truncated": witness[:-1],
    "wrongTag": bytes([0x31]) + witness[1:],
    "empty": b"",
    "legacy44": legacy,
}
assert set(vector["samples"]) == set(expected_samples)
for label, expected in expected_samples.items():
    item = vector["samples"][label]
    actual = bytes.fromhex(item["hex"])
    assert actual == expected
    assert item["bytes"] == len(expected)
    assert item["sha256"] == hashlib.sha256(expected).hexdigest()
assert witness.startswith(bytes.fromhex("30820a32300b0609608648016503040313"))
assert legacy != witness
hint_input = b"certconcord/tlog-ml-dsa-87/v1\n" + name + b"\n" + witness
assert hashlib.sha256(hint_input).hexdigest() == vector["hintInputSha256"]
assert hashlib.sha256(hint_input).digest()[:4].hex() == vector["hintHex"] == brand["hintHex"]

expected_cases = {
    "direct-config-der-valid": ("der", "witness", "VALID"),
    "direct-config-native-public": ("native-public", "witness", "VALID"),
    "direct-config-native-private": ("native-private", "witness", "VALID"),
    "direct-config-der-truncated": ("der", "truncated", "NOTE_KEY_SCHEME"),
    "direct-config-der-wrong-tag": ("der", "wrongTag", "NOTE_KEY_SCHEME"),
    "direct-config-der-empty": ("der", "empty", "NOTE_KEY_SCHEME"),
    "direct-config-name-first": ("der", "truncated", "SUBTREE_NAME"),
    "direct-config-legacy44": ("der", "legacy44", "NOTE_KEY_SCHEME"),
}
cases = {item["id"]: item for item in vector["cases"]}
assert len(cases) == len(vector["cases"]) == len(expected_cases)
for case_id, expectation in expected_cases.items():
    item = cases[case_id]
    assert (item["mode"], item["sample"], item["expected"]) == expectation
    assert item.get("name", name.decode("utf-8")) == ("" if case_id.endswith("name-first") else name.decode("utf-8"))
print(f"Verified {len(expected_samples)} complete DER samples, the four-byte hint, and expectations for {len(cases)} Node cases")
