"""Independently check RFC 6962 zero-tree bytes and the case expectations."""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
raw = (root / "vectors/consistency-zero-root.json").read_bytes()
assert raw.endswith(b"\n") and b"\r" not in raw
vector = json.loads(raw)
sources = json.loads((root / "sources.json").read_bytes())
rfc = next(item for item in sources["sources"] if item["id"] == "rfc6962MerkleHash")
assert vector["source"] == {"id": rfc["id"], "sha256": rfc["sha256"]}
assert rfc["sha256"] == "08fdf31c10b9f20872a65c027a9fe8cee27280f930120784241a57de744752af"

empty = hashlib.sha256(b"").digest()
leaf_data = bytes.fromhex(vector["leafDataHex"])
leaf = hashlib.sha256(b"\x00" + leaf_data).digest()
wrong = bytes([0x55]) * 32
assert leaf_data == b"x"
assert bytes.fromhex(vector["canonicalEmptyRootHex"]) == empty
assert bytes.fromhex(vector["leafHashHex"]) == leaf
assert bytes.fromhex(vector["wrongRootHex"]) == wrong


def expected_consistency(old_size, new_size, old_root, new_root, proof):
    if old_size == 0:
        return not proof and old_root == empty and (new_size != 0 or new_root == empty)
    if old_size == new_size:
        return not proof and old_root == new_root
    raise AssertionError("out-of-scope nonzero growth")


expected_cases = {
    "consistency-zero-empty": True,
    "consistency-zero-to-one": True,
    "consistency-zero-wrong-old-empty": False,
    "consistency-zero-wrong-new-empty": False,
    "consistency-zero-wrong-old-growth": False,
    "consistency-zero-nonempty-proof": False,
    "consistency-zero-unverified-new-root": True,
    "consistency-one-equal": True,
    "consistency-one-mismatched-root": False,
}
cases = {item["id"]: item for item in vector["cases"]}
assert len(cases) == len(vector["cases"]) == len(expected_cases)
for case_id, expected in expected_cases.items():
    item = cases[case_id]
    old_size, new_size = int(item["oldSize"]), int(item["newSize"])
    old_root, new_root = bytes.fromhex(item["oldRootHex"]), bytes.fromhex(item["newRootHex"])
    proof = [bytes.fromhex(value) for value in item["proofHex"]]
    assert len(old_root) == len(new_root) == 32
    assert old_size <= new_size
    assert (item["expected"] == "VALID") is expected
    assert expected_consistency(old_size, new_size, old_root, new_root, proof) is expected

print(f"Verified empty and leaf SHA-256 bytes and {len(cases)} zero-root case expectations")
