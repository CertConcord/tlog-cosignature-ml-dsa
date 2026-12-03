"""Build deterministic server key-snapshot wire and behavior fixtures."""

import base64
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
source_paths = ["vectors/subtree-live-sign.json", "vectors/http-key-snapshot.json",
                "vectors/subtree-response-auth.json", "vectors/add-checkpoint.json"]
sources = {name: (ROOT / name).read_bytes() for name in source_paths}
live = json.loads(sources[source_paths[0]])
http = json.loads(sources[source_paths[1]])
add = json.loads(sources[source_paths[3]])
sha = lambda value: hashlib.sha256(value).hexdigest()


def wire(raw):
    return {"utf8Hex": raw.hex(), "bytes": len(raw), "sha256": sha(raw)}


request = bytes.fromhex(live["request"]["utf8Hex"])
response = bytes.fromhex(live["frozenResponse"]["utf8Hex"])
assert len(request) == 6527 and len(response) == 6173
request_text = request.decode("utf-8")
proof_line = request_text.split("\n")[2]
assert proof_line and request_text.count(proof_line) == 1
changed_proof = request_text.replace(
    proof_line, ("B" if proof_line[0] == "A" else "A") + proof_line[1:]
).encode("utf-8")
match = re.search(r"(\u2014 [^\n]+ [A-Za-z0-9+/]{24})([A-Za-z0-9+/])", request_text)
assert match is not None
letter = "B" if match.group(2) == "A" else "A"
changed_checkpoint = (request_text[:match.start(2)] + letter
                      + request_text[match.end(2):]).encode("utf-8")
bad_signature = bytes.fromhex(live["badSignatureHex"])
assert len(bad_signature) == 4627
bad_response = base64.b64encode(bad_signature) + b"\n"
assert len(bad_response) == len(response)

cases = []
for entry in ("text", "bytes"):
    for key in ("public", "private"):
        for mutation in ("none", "originKnown", "sign"):
            cases.append({"id": f"server-key-{entry}-{key}-{mutation}", "entry": entry,
                          "key": key, "mutation": mutation, "request": "valid",
                          "expected": "VALID", "originCalls": 1, "signCalls": 1,
                          "proofReads": 2, "hintDerivations": 1})
    cases.extend([
        {"id": f"server-key-{entry}-bad-signer", "entry": entry,
         "key": "public", "mutation": "bad-signer", "request": "valid",
         "expected": "SUBTREE_SIGNER_SIGNATURE", "originCalls": 1, "signCalls": 1},
        {"id": f"server-key-{entry}-short-signer", "entry": entry,
         "key": "public", "mutation": "short-signer", "request": "valid",
         "expected": "SUBTREE_SIGNATURE_LENGTH", "originCalls": 1, "signCalls": 1},
        {"id": f"server-key-{entry}-unknown-origin", "entry": entry,
         "key": "public", "mutation": "unknown-origin", "request": "valid",
         "expected": "HTTP_404", "originCalls": 1, "signCalls": 0},
        *({"id": f"server-key-{entry}-{key}", "entry": entry,
           "key": key, "mutation": "invalid-local-key", "request": "valid",
           "expected": "NOTE_KEY_SCHEME", "originCalls": 0, "signCalls": 0}
          for key in ("symmetric", "ed25519", "legacy44")),
        {"id": f"server-key-{entry}-invalid-proof", "entry": entry,
         "key": "public", "mutation": "none", "request": "invalidProof",
         "expected": "HTTP_422", "originCalls": 0, "signCalls": 0},
        {"id": f"server-key-{entry}-invalid-checkpoint", "entry": entry,
         "key": "public", "mutation": "none", "request": "invalidCheckpoint",
         "expected": "HTTP_403", "originCalls": 0, "signCalls": 0},
        {"id": f"server-key-{entry}-malformed", "entry": entry,
         "key": "public", "mutation": "none", "request": "malformed",
         "expected": "HTTP_400", "originCalls": 0, "signCalls": 0},
    ])
assert len(cases) == 30 and len({item["id"] for item in cases}) == 30
vector = {
    "schemaVersion": 1,
    "profile": "experimental-ML-DSA-87-server-key-snapshot",
    "sources": [{"path": name, "sha256": sha(raw)} for name, raw in sources.items()],
    "witness": {"name": live["witness"]["name"], "at": live["witness"]["at"],
                "spkiSha256": sha(bytes.fromhex(live["witness"]["spkiHex"])),
                "pkcs8Sha256": sha(bytes.fromhex(live["witness"]["pkcs8Hex"])),
                "legacy44SpkiSha256": sha(bytes.fromhex(http["witness"]["legacy44SpkiHex"])),
                "ed25519SpkiSha256": sha(bytes.fromhex(add["log"]["ed25519SpkiHex"]))},
    "wires": {"valid": wire(request), "invalidProof": wire(changed_proof),
              "invalidCheckpoint": wire(changed_checkpoint),
              "malformed": wire(b"not-subtree\n"), "response": wire(response),
              "badResponse": wire(bad_response)},
    "signerInputHex": live["signerInputHex"],
    "cases": cases,
}
target = ROOT / "vectors/server-key-snapshot.json"
target.write_bytes((json.dumps(vector, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
print(f"Built {len(cases)} server key-snapshot cases; {sha(target.read_bytes())}")
