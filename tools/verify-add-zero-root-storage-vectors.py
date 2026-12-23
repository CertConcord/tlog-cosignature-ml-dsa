"""Independently replay zero-tree requests and the stored witness signature."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/add-zero-root-storage.json').read_bytes())
source = (root / 'vectors/subtree-live-sign.json').read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(source) == vector['sourceLiveVectorSha256']
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)


def raw(entry):
    value = bytes.fromhex(entry['utf8Hex'])
    assert len(value) == entry['bytes'] and sha(value) == entry['sha256']
    return value


canonical = hashlib.sha256(b'').digest()
wrong = bytes(32)
assert canonical.hex() == vector['roots']['canonicalHex']
assert wrong.hex() == vector['roots']['wrongHex'] and canonical != wrong
origin = vector['origin'].encode('utf-8')
log_spki = bytes.fromhex(vector['log']['spkiHex'])
log_id = hashlib.sha256(origin + b'\n\x01' + log_spki[-32:]).digest()[:4]
assert log_id.hex() == vector['log']['keyIDHex']
for label, expected_root in (('canonical', canonical), ('wrong', wrong)):
    request = raw(vector['wires'][label])
    assert request.startswith(b'old 0\n\n')
    body, separator, log_line = request[7:].partition(b'\n\n')
    assert separator
    assert body == origin + b'\n0\n' + base64.b64encode(expected_root)
    match = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', log_line)
    assert match and match.group(1) == origin
    payload = base64.b64decode(match.group(2), validate=True)
    assert payload[:4] == log_id
    assert ed25519.verify(log_spki[-32:], body + b'\n', payload[4:])

success = raw(vector['responses']['success'])
assert len(success) == 6218 and raw(vector['responses']['empty']) == b''
match = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', success)
assert match
name = match.group(1)
assert name.decode('utf-8') == vector['witness']['name']
payload = base64.b64decode(match.group(2), validate=True)
spki = bytes.fromhex(vector['witness']['spkiHex'])
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
at = vector['witness']['at']
assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == at
message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + at.to_bytes(8, 'big')
           + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + (0).to_bytes(8, 'big')
           + canonical)
assert len(message) == vector['signedInput']['bytes'] and sha(message) == vector['signedInput']['sha256']
ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, payload[12:])
assert len(payload[12:]) == ml_dsa_87.SIGNATURE_SIZE
assert vector['cases'] == [
    {'id': 'add-zero-root-canonical', 'wire': 'canonical', 'expected': 'HTTP_200', 'signerCalls': 1, 'response': 'success'},
    {'id': 'add-zero-root-wrong', 'wire': 'wrong', 'expected': 'HTTP_422', 'signerCalls': 0, 'response': 'empty'},
]
print('independent zero-root replay: two authenticated 206-byte requests, canonical root, wrong root and 6,218-byte witness response verified')
