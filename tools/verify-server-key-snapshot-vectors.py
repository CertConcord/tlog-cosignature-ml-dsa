"""Independently reconstruct the server snapshot wires and verify stored signatures."""

import base64
import hashlib
import json
import re
from pathlib import Path

from pqcrypto import InvalidSignatureError
from pqcrypto.sign import ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def wire(item):
    raw = bytes.fromhex(item["utf8Hex"])
    assert len(raw) == item["bytes"] and sha(raw) == item["sha256"]
    return raw


def signed_input(name, origin, start, end, root, timestamp):
    name, origin = name.encode("utf-8"), origin.encode("utf-8")
    assert 1 <= len(name) <= 255 and 1 <= len(origin) <= 255 and len(root) == 32
    return (b"subtree/v1\n\0" + bytes([len(name)]) + name
            + timestamp.to_bytes(8, "big") + bytes([len(origin)]) + origin
            + start.to_bytes(8, "big") + end.to_bytes(8, "big") + root)


def rejects(public, message, signature):
    try:
        ml_dsa_87.verify(public, message, signature, context=b"")
    except InvalidSignatureError:
        return
    raise AssertionError("altered signature accepted")


data = json.loads((ROOT / "vectors/server-key-snapshot.json").read_bytes())
sources = {}
for source in data["sources"]:
    raw = (ROOT / source["path"]).read_bytes()
    assert sha(raw) == source["sha256"]
    sources[source["path"]] = json.loads(raw)
live = sources["vectors/subtree-live-sign.json"]
http = sources["vectors/http-key-snapshot.json"]
auth = sources["vectors/subtree-response-auth.json"]
add = sources["vectors/add-checkpoint.json"]
assert data["witness"]["name"] == live["witness"]["name"]
assert data["witness"]["at"] == live["witness"]["at"]
spki = bytes.fromhex(live["witness"]["spkiHex"])
assert sha(spki) == data["witness"]["spkiSha256"]
assert sha(bytes.fromhex(live["witness"]["pkcs8Hex"])) == data["witness"]["pkcs8Sha256"]
assert sha(bytes.fromhex(http["witness"]["legacy44SpkiHex"])) == data["witness"]["legacy44SpkiSha256"]
ed25519_spki = bytes.fromhex(add["log"]["ed25519SpkiHex"])
assert len(ed25519_spki) == 44 and ed25519_spki[:12] == bytes.fromhex("302a300506032b6570032100")
assert sha(ed25519_spki) == data["witness"]["ed25519SpkiSha256"]
public = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
assert len(public) == ml_dsa_87.PUBLIC_KEY_SIZE

cp = auth["checkpoint"]
subtree = auth["subtree"]
name = data["witness"]["name"]
origin = cp["origin"]
checkpoint_root = bytes.fromhex(cp["rootHex"])
checkpoint_time = live["checkpoint"]["timestamp"]
checkpoint_message = signed_input(name, origin, 0, cp["size"], checkpoint_root,
                                  checkpoint_time)
assert checkpoint_message.hex() == live["checkpoint"]["signedInputHex"]
checkpoint_signature = bytes.fromhex(live["checkpoint"]["signatureHex"])
ml_dsa_87.verify(public, checkpoint_message, checkpoint_signature, context=b"")
payload = (bytes.fromhex(live["witness"]["keyIDHex"])
           + checkpoint_time.to_bytes(8, "big") + checkpoint_signature)
note = (origin.encode("utf-8") + b"\n" + str(cp["size"]).encode("ascii") + b"\n"
        + base64.b64encode(checkpoint_root) + b"\n\n"
        + "— ".encode("utf-8") + name.encode("utf-8") + b" "
        + base64.b64encode(payload) + b"\n")
assert note == bytes.fromhex(live["checkpoint"]["note"]["utf8Hex"])

subtree_root = bytes.fromhex(subtree["rootHex"])
proof = [bytes.fromhex(value) for value in subtree["proofHex"]]
request = (f"subtree {subtree['start']} {subtree['end']}\n".encode("ascii")
           + base64.b64encode(subtree_root) + b"\n"
           + b"".join(base64.b64encode(value) + b"\n" for value in proof)
           + b"\n" + note)
assert request == wire(data["wires"]["valid"])
assert request == bytes.fromhex(live["request"]["utf8Hex"]) and len(request) == 6527
message = signed_input(name, origin, subtree["start"], subtree["end"], subtree_root, 0)
assert message.hex() == data["signerInputHex"] == live["signerInputHex"]
response = wire(data["wires"]["response"])
assert response == bytes.fromhex(live["frozenResponse"]["utf8Hex"]) and len(response) == 6173
signature = base64.b64decode(response[:-1], validate=True)
assert base64.b64encode(signature) + b"\n" == response
ml_dsa_87.verify(public, message, signature, context=b"")
bad_response = wire(data["wires"]["badResponse"])
bad_signature = base64.b64decode(bad_response[:-1], validate=True)
assert bad_signature == bytes.fromhex(live["badSignatureHex"])
rejects(public, message, bad_signature)

request_text = request.decode("utf-8")
proof_line = request_text.split("\n")[2]
assert request_text.count(proof_line) == 1
changed_proof = request_text.replace(
    proof_line, ("B" if proof_line[0] == "A" else "A") + proof_line[1:]
).encode("utf-8")
assert changed_proof == wire(data["wires"]["invalidProof"])
match = re.search(r"(\u2014 [^\n]+ [A-Za-z0-9+/]{24})([A-Za-z0-9+/])", request_text)
assert match is not None
letter = "B" if match.group(2) == "A" else "A"
changed_checkpoint = (request_text[:match.start(2)] + letter
                      + request_text[match.end(2):]).encode("utf-8")
assert changed_checkpoint == wire(data["wires"]["invalidCheckpoint"])
changed_line = changed_checkpoint.split(b"\n\n", 2)[-1]
prefix = "— ".encode("utf-8") + name.encode("utf-8") + b" "
assert changed_line.startswith(prefix) and changed_line.endswith(b"\n")
changed_payload = base64.b64decode(changed_line[len(prefix):-1], validate=True)
assert changed_payload[:12] == payload[:12]
rejects(public, checkpoint_message, changed_payload[12:])
assert wire(data["wires"]["malformed"]) == b"not-subtree\n"

cases = data["cases"]
assert len(cases) == 30 and len({case["id"] for case in cases}) == 30
assert {case["entry"] for case in cases} == {"text", "bytes"}
assert {case["expected"] for case in cases} == {
    "VALID", "HTTP_400", "HTTP_403", "HTTP_404", "HTTP_422",
    "NOTE_KEY_SCHEME", "SUBTREE_SIGNER_SIGNATURE", "SUBTREE_SIGNATURE_LENGTH",
}
print("Reconstructed the 6527-byte request and altered request wires; compared the 6173-byte response with its frozen source, decoded and re-encoded it, verified stored ML-DSA-87 signatures, and checked 30 case IDs/domains including both Ed25519 key-role rejections")
