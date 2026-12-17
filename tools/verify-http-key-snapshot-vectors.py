"""Independently check frozen HTTP bytes and ML-DSA-87 signatures."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto import InvalidSignatureError
from pqcrypto.sign import ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(item):
    raw = bytes.fromhex(item["utf8Hex"])
    assert len(raw) == item["bytes"] and sha(raw) == item["sha256"]
    return raw


def signed_input(name, origin, start, end, root, timestamp):
    name, origin = name.encode("utf-8"), origin.encode("utf-8")
    return (b"subtree/v1\n\0" + bytes([len(name)]) + name
            + timestamp.to_bytes(8, "big") + bytes([len(origin)]) + origin
            + start.to_bytes(8, "big") + end.to_bytes(8, "big") + root)


def rejects(public, message, signature):
    try:
        ml_dsa_87.verify(public, message, signature, context=b"")
    except InvalidSignatureError:
        return
    raise AssertionError("altered signature accepted")


vector = json.loads((ROOT / "vectors/http-key-snapshot.json").read_bytes())
sources = {}
for item in vector["sources"]:
    raw = (ROOT / item["path"]).read_bytes()
    assert sha(raw) == item["sha256"]
    sources[item["path"]] = json.loads(raw)
live = sources["vectors/subtree-live-sign.json"]
add = sources["vectors/add-checkpoint.json"]
assert sha(bytes.fromhex(live["witness"]["pkcs8Hex"])) == vector["witness"]["privatePkcs8Sha256"]
assert vector["witness"]["spkiHex"] == live["witness"]["spkiHex"]
public = bytes.fromhex(vector["witness"]["spkiHex"])[-2592:]
assert len(public) == ml_dsa_87.PUBLIC_KEY_SIZE
hint = hashlib.sha256((b"certconcord/tlog-ml-dsa-87/v1\n"
                       + vector["witness"]["name"].encode("utf-8") + b"\n"
                       + bytes.fromhex(vector["witness"]["spkiHex"]))).digest()[:4]
assert hint == bytes.fromhex(live["witness"]["keyIDHex"])
other_spki = bytes.fromhex(vector["witness"]["otherSpkiHex"])
assert other_spki == bytes.fromhex(vector["witness"]["spkiHex"])[:-1] + bytes([bytes.fromhex(vector["witness"]["spkiHex"])[-1] ^ 1])
assert hashlib.sha256(b"certconcord/tlog-ml-dsa-87/v1\n" + vector["witness"]["name"].encode("utf-8") + b"\n" + other_spki).digest()[:4] != hint

sign = vector["wires"]["sign"]
sign_request, sign_response = wire(sign["request"]), wire(sign["valid"])
assert wire(sign["malformed"]) == b"invalid\n"
assert sign_request == bytes.fromhex(live["request"]["utf8Hex"])
assert sign_response == bytes.fromhex(live["frozenResponse"]["utf8Hex"])
assert sign_request.endswith(bytes.fromhex(live["checkpoint"]["note"]["utf8Hex"]))
carriage, note = sign_request.split(b"\n\n", 1)
range_line, subtree_root_text, *proof_lines = carriage.split(b"\n")
_, start_text, end_text = range_line.split(b" ")
subtree_root = base64.b64decode(subtree_root_text, validate=True)
assert len(subtree_root) == 32 and all(len(base64.b64decode(line, validate=True)) == 32 for line in proof_lines)
checkpoint_body, checkpoint_line = note.split(b"\n\n", 1)
origin, size_text, checkpoint_root_text = checkpoint_body.split(b"\n")
checkpoint_root = base64.b64decode(checkpoint_root_text, validate=True)
prefix = "— ".encode("utf-8") + vector["witness"]["name"].encode("utf-8") + b" "
assert checkpoint_line.startswith(prefix) and checkpoint_line.endswith(b"\n")
checkpoint_payload = base64.b64decode(checkpoint_line[len(prefix):-1], validate=True)
assert checkpoint_payload[:4] == hint
checkpoint_time = int.from_bytes(checkpoint_payload[4:12], "big")
checkpoint_input = signed_input(vector["witness"]["name"], origin.decode("utf-8"), 0,
                                int(size_text), checkpoint_root, checkpoint_time)
assert checkpoint_input.hex() == live["checkpoint"]["signedInputHex"]
ml_dsa_87.verify(public, checkpoint_input, checkpoint_payload[12:], context=b"")
assert sign_response.endswith(b"\n")
sign_sig = base64.b64decode(sign_response[:-1], validate=True)
sign_message = signed_input(vector["witness"]["name"], origin.decode("utf-8"),
                            int(start_text), int(end_text), subtree_root, 0)
assert sign_message.hex() == live["signerInputHex"]
ml_dsa_87.verify(public, sign_message, sign_sig, context=b"")
bad_sign = base64.b64decode(wire(sign["bad"])[:-1], validate=True)
assert bad_sign == bytes.fromhex(live["badSignatureHex"])
rejects(public, sign_message, bad_sign)

add_wires = vector["wires"]["add"]
add_request, add_response = wire(add_wires["request"]), wire(add_wires["valid"])
assert add_request == bytes.fromhex(next(x for x in add["cases"] if x["id"] == "add-extend-7-to-13")["wireUtf8Hex"])
assert add_response == bytes.fromhex(next(x for x in add["cases"] if x["id"] == "add-extend-7-to-13")["responseUtf8Hex"])
assert wire(add_wires["stale"]) == bytes.fromhex(next(x for x in add["cases"] if x["id"] == "add-stale-old-size")["wireUtf8Hex"])
assert wire(add_wires["conflict"]) == b"7\n" and wire(add_wires["badConflict"]) == b"07\n"
head, checkpoint = add_request.split(b"\n\n", 1)
assert head.startswith(b"old 7\n")
origin, size_text, root_text = checkpoint.split(b"\n", 3)[:3]
size = int(size_text)
root = base64.b64decode(root_text, validate=True)
assert len(root) == 32
prefix = "— ".encode("utf-8") + vector["witness"]["name"].encode("utf-8") + b" "
assert add_response.startswith(prefix) and add_response.endswith(b"\n")
payload = base64.b64decode(add_response[len(prefix):-1], validate=True)
assert len(payload) == 4 + 8 + 4627 and payload[:4] == hint
timestamp = int.from_bytes(payload[4:12], "big")
assert timestamp == add_wires["responseTimestamp"]
message = signed_input(vector["witness"]["name"], origin.decode("utf-8"), 0,
                       size, root, timestamp)
ml_dsa_87.verify(public, message, payload[12:], context=b"")
wrong_response = wire(add_wires["bad"])
other_case = next(x for x in add["cases"] if x["id"] == "add-extend-13-to-20")
assert wrong_response == bytes.fromhex(other_case["responseUtf8Hex"])
wrong_payload = base64.b64decode(wrong_response[len(prefix):-1], validate=True)
assert wrong_payload != payload
other_checkpoint = bytes.fromhex(other_case["wireUtf8Hex"]).split(b"\n\n", 1)[1]
other_origin, other_size_text, other_root_text = other_checkpoint.split(b"\n", 3)[:3]
other_message = signed_input(vector["witness"]["name"], other_origin.decode("utf-8"), 0,
                             int(other_size_text), base64.b64decode(other_root_text, validate=True),
                             int.from_bytes(wrong_payload[4:12], "big"))
ml_dsa_87.verify(public, other_message, wrong_payload[12:], context=b"")
rejects(public, message, wrong_payload[12:])

assert len(vector["cases"]) == 26
assert len({case["id"] for case in vector["cases"]}) == 26
for case in vector["cases"]:
    assert case["posts"] in (0, 1)
    assert case["expected"] in ("VALID", "CONFLICT", "NOTE_KEY_SCHEME", "SUBTREE_SIGNATURE",
                                 "SUBTREE_HTTP_URL", "CHECKPOINT_TIME", "ADD_CHECKPOINT_SIGNATURE",
                                 "ADD_CHECKPOINT_CONFLICT_BODY", "ADD_CHECKPOINT_HTTP_URL",
                                 "ADD_CHECKPOINT_TIME", "SUBTREE_NAME", "SUBTREE_WITNESS_KEY", "SUBTREE_REQUEST",
                                 "ADD_CHECKPOINT_RESPONSE",
                                 "CHECKPOINT_FUTURE")
print("Verified source-linked request and response bytes, reconstructed signing inputs, valid subtree cosignatures, the altered subtree cosignature, the authentic 13-to-20 add response rejected for 7-to-13, and 409 bodies; checked 26 case IDs and field domains")
