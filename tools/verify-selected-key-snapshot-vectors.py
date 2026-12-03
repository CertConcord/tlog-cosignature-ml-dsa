"""Rebuild the selected key's bytes and independently verify the stored signature."""

import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
raw = (root / "vectors/selected-key-snapshot.json").read_bytes()
assert raw.endswith(b"\n") and b"\r" not in raw
vector = json.loads(raw)
sources = {}
for entry in vector["sources"]:
    source_raw = (root / entry["path"]).read_bytes()
    assert hashlib.sha256(source_raw).hexdigest() == entry["sha256"]
    sources[entry["path"]] = json.loads(source_raw)
source = sources["vectors/key-discovery.json"]
prefix = sources["vectors/prefix.json"]
name = bytes.fromhex(vector["nameUtf8Hex"])
spki = bytes.fromhex(vector["selectedSpkiHex"])
legacy44 = bytes.fromhex(source["keys"]["legacy44"])
signed_input = bytes.fromhex(vector["signedInputHex"])
signature = bytes.fromhex(vector["signatureHex"])
assert vector["profile"] == source["profile"] == prefix["profile"]
assert name == source["name"].encode("utf-8")
assert spki == bytes.fromhex(source["keys"]["primary"]) == bytes.fromhex(prefix["spki"])
assert signed_input == bytes.fromhex(prefix["input"])
assert signature == bytes.fromhex(prefix["signature"])
assert len(spki) == 2614 and len(signed_input) == 103 and len(signature) == ml_dsa_87.SIGNATURE_SIZE == 4627
assert hashlib.sha256(spki).hexdigest() == vector["selectedSpkiSha256"]
assert hashlib.sha256(legacy44).hexdigest() == vector["legacy44SpkiSha256"]
assert hashlib.sha256(signature).hexdigest() == vector["signatureSha256"]
assert bytes.fromhex("0609608648016503040313") in spki
assert bytes.fromhex("0609608648016503040311") in legacy44

def hint(key_bytes):
    value = b"certconcord/tlog-ml-dsa-87/v1\n" + name + b"\n" + key_bytes
    return hashlib.sha256(value).digest()[:4]

assert hint(spki).hex() == vector["hintHex"] == source["keyHint"] == prefix["keyHint"]
assert hint(bytes.fromhex(source["keys"]["second"])).hex() == vector["secondHintHex"]
assert vector["secondHintHex"] != vector["hintHex"]
ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], signed_input, signature, context=b"")

expected = {
    "selected-key-single": ("single-primary", "VALID"),
    "selected-key-later-getter-mutation": ("later-unrelated-name-mutates-primary-prototype", "VALID"),
    "selected-key-post-return-mutation": ("caller-mutates-primary-prototype-after-return", "VALID"),
    "selected-key-duplicate-object": ("same-primary-object-twice", "NOTE_KEY_AMBIGUOUS"),
    "selected-key-duplicate-spki": ("separate-primary-objects-with-identical-spki", "NOTE_KEY_AMBIGUOUS"),
    "selected-key-legacy44-only": ("ml-dsa-44-only", "NOTE_KEY_UNKNOWN"),
    "selected-key-wrong-hint": ("primary-with-second-hint", "NOTE_KEY_UNKNOWN"),
    "selected-key-65-candidates": ("primary-plus-64-unrelated", "NOTE_KEY_CANDIDATES"),
}
cases = {item["id"]: item for item in vector["cases"]}
assert len(cases) == len(vector["cases"]) == len(expected)
for case_id, (scenario, outcome) in expected.items():
    assert (cases[case_id]["scenario"], cases[case_id]["expected"]) == (scenario, outcome)

print(f"Verified 2 SPKI byte strings, the 4-byte hint, 103-byte input, stored ML-DSA-87 signature, and {len(cases)} case descriptors")
