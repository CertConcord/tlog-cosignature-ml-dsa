"""Independent RFC 8032 and ML-DSA-87 replay of the 64-key monitor boundary."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/monitor-65-signatures.json').read_bytes())
source = json.loads((root / 'vectors/add-checkpoint.json').read_bytes())
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed)
sha = lambda data: hashlib.sha256(data).digest()
sha512 = lambda data: hashlib.sha512(data).digest()
raw = lambda field: bytes.fromhex(vector[field + 'Utf8Hex'])


def encode(point):
    x, y, z, _ = point
    inv = pow(z, ed.P - 2, ed.P)
    xx, yy = x * inv % ed.P, y * inv % ed.P
    return (yy | ((xx & 1) << 255)).to_bytes(32, 'little')


def ed25519_from_seed(seed, message):
    h = sha512(seed)
    scalar = int.from_bytes(h[:32], 'little') & ((1 << 254) - 8)
    scalar |= 1 << 254
    public = encode(ed._mul(scalar, ed.G))
    nonce = int.from_bytes(sha512(h[32:] + message), 'little') % ed.L
    r = encode(ed._mul(nonce, ed.G))
    challenge = int.from_bytes(sha512(r + public + message), 'little') % ed.L
    signature = r + ((nonce + challenge * scalar) % ed.L).to_bytes(32, 'little')
    assert ed.verify(public, message, signature)
    return public, signature


origin = vector['origin'].encode()
root_hash = bytes.fromhex(vector['rootHex'])
assert len(origin) <= 255 and len(root_hash) == 32 and vector['size'] == 7
body = origin + b'\n7\n' + base64.b64encode(root_hash) + b'\n'
lines = []
for index in range(64):
    seed = sha(f'certconcord/tlog-64-log-keys/v1/{index}\n'.encode('ascii'))
    public, signature = ed25519_from_seed(seed, body)
    spki = bytes.fromhex(vector['logSpkiHex'][index])
    assert spki == bytes.fromhex('302a300506032b6570032100') + public
    hint = sha(origin + b'\n\x01' + public)[:4]
    lines.append(b'\xe2\x80\x94 ' + origin + b' ' + base64.b64encode(hint + signature) + b'\n')
assert len(lines) == len(set(lines)) == 64

response = raw('response')
source_case = next(item for item in source['cases'] if item['id'] == vector['sourceCase'])
assert response == bytes.fromhex(source_case['responseUtf8Hex'])
match = re.fullmatch(rb'\xe2\x80\x94 ([^\x20\n]+) ([A-Za-z0-9+/=]+)\n', response)
assert match and match.group(1) == vector['witnessName'].encode()
payload = base64.b64decode(match.group(2), validate=True)
witness_spki = bytes.fromhex(vector['witnessSpkiHex'])
witness_hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + match.group(1) + b'\n' + witness_spki)[:4]
assert payload[:4] == witness_hint and int.from_bytes(payload[4:12], 'big') == vector['at']
message = (b'subtree/v1\n\0' + bytes([len(match.group(1))]) + match.group(1) + vector['at'].to_bytes(8, 'big')
           + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + (7).to_bytes(8, 'big') + root_hash)
ml_dsa_87.verify(witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, payload[12:])

request64 = b'old 0\n\n' + body + b'\n' + b''.join(lines)
request65 = request64 + lines[0]
monitor65 = body + b'\n' + b''.join(lines) + response
monitor66 = body + b'\n' + b''.join(lines) + lines[0] + response
for name, data in [('request64', request64), ('request65', request65), ('response', response),
                   ('monitor65', monitor65), ('monitor66', monitor66)]:
    assert data == raw(name)
    assert len(data) == vector[name + 'Bytes']
    assert sha(data).hex() == vector[name + 'Sha256']
assert vector['inputSignatureCount'] == 64 and vector['monitorSignatureCount'] == 65
assert vector['rejectedMonitorSignatureCount'] == 66
assert [item['expected'] for item in vector['cases']] == ['VALID', 'CHECKPOINT_SIGNATURE_LIMIT',
                                                            'VALID', 'CHECKPOINT_SIGNATURE_LIMIT']
print(f'independent monitor replay: {len(request64)} accepted request bytes, 64 Ed25519 signatures, '
      f'{len(monitor65)} accepted monitor bytes, verified ML-DSA-87 witness signature')
