"""Independently verify raw add-checkpoint UTF-8 bytes and frozen signatures."""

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
vector = json.loads((root / 'vectors/add-raw-utf8.json').read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
source = (root / 'vectors/add-checkpoint.json').read_bytes()
live = (root / 'vectors/subtree-live-sign.json').read_bytes()
assert sha(source) == vector['sourceAddVectorSha256']
assert sha(live) == vector['sourceLiveVectorSha256']
base = json.loads(source)

spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)


def raw(entry):
    data = bytes.fromhex(entry['utf8Hex'])
    assert len(data) == entry['bytes'] and sha(data) == entry['sha256']
    return data


wires = {name: raw(item) for name, item in vector['wires'].items()}
valid = wires['valid']
assert len(valid) == 180
assert {name: len(wires[name]) for name in ('invalidOrigin', 'invalidKeyName', 'overlong', 'bom')} == {
    'invalidOrigin': 178, 'invalidKeyName': 178, 'overlong': 179, 'bom': 183}
assert wires['invalidOrigin'].decode('utf-8', 'replace') == valid.decode('utf-8')
assert wires['invalidKeyName'].decode('utf-8', 'replace') == valid.decode('utf-8')
assert wires['bom'] == b'\xef\xbb\xbf' + valid
for name in ('invalidOrigin', 'invalidKeyName', 'overlong'):
    try:
        wires[name].decode('utf-8', 'strict')
    except UnicodeDecodeError:
        pass
    else:
        raise AssertionError(name)
oversized = valid + b'x' * (vector['oversized']['bytes'] - len(valid))
assert vector['oversized']['prefix'] == 'valid' and vector['oversized']['suffixAscii'] == 'x'
assert len(oversized) == 1048577 and sha(oversized) == vector['oversized']['sha256']
growth = vector['growth']
assert growth == {'source': 'valid', 'viewOffset': 5, 'initialBackingBytes': 185,
                  'maxBackingBytes': 186, 'admittedBytes': 180, 'grownViewBytes': 181,
                  'appendedHex': 'ff'}
grown_wire = valid + bytes.fromhex(growth['appendedHex'])
assert len(grown_wire) == growth['grownViewBytes']
try:
    grown_wire.decode('utf-8', 'strict')
except UnicodeDecodeError:
    pass
else:
    raise AssertionError('grown wire must be invalid outside admitted extent')

head, separator, checkpoint = valid.partition(b'\n\n')
assert separator and head == b'old 0'
body, separator, log_line = checkpoint.partition(b'\n\n')
assert separator
origin, size, root_text = body.split(b'\n')
assert origin.decode('utf-8') == vector['origin'] and size == b'7'
checkpoint_root = base64.b64decode(root_text, validate=True)
assert checkpoint_root.hex() == vector['checkpointRootHex'] == base['roots']['7']
log_match = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', log_line)
assert log_match and log_match.group(1) == origin
log_payload = base64.b64decode(log_match.group(2), validate=True)
log_spki = bytes.fromhex(vector['log']['spkiHex'])
log_id = hashlib.sha256(origin + b'\n\x01' + log_spki[-32:]).digest()[:4]
assert log_payload[:4] == log_id and log_id.hex() == vector['log']['keyIDHex']
assert log_payload[4:] == bytes.fromhex(vector['log']['signatureHex'])
assert ed25519.verify(log_spki[-32:], body + b'\n', log_payload[4:])
reconstructed_body = origin + b'\n7\n' + base64.b64encode(checkpoint_root) + b'\n'
reconstructed_line = b'\xe2\x80\x94 ' + origin + b' ' + base64.b64encode(log_id + log_payload[4:]) + b'\n'
reconstructed_request = b'old 0\n\n' + reconstructed_body + b'\n' + reconstructed_line
assert reconstructed_body == body + b'\n'
assert reconstructed_request == valid

response = raw(vector['responses']['success'])
assert len(response) == 6218 and raw(vector['responses']['empty']) == b''
match = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', response)
assert match and match.group(1).decode('utf-8') == vector['witness']['name']
signed = base64.b64decode(match.group(2), validate=True)
name = match.group(1)
spki = bytes.fromhex(vector['witness']['spkiHex'])
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
at = vector['witness']['at']
assert signed[:4] == hint and int.from_bytes(signed[4:12], 'big') == at
message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + at.to_bytes(8, 'big')
           + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + (7).to_bytes(8, 'big')
           + checkpoint_root)
assert len(message) == vector['signedInput']['bytes'] and sha(message) == vector['signedInput']['sha256']
ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, signed[12:])
assert len(signed[12:]) == ml_dsa_87.SIGNATURE_SIZE

expected = {
    'add-raw-utf8-valid': ('valid', 'HTTP_200', 1, 'success'),
    'add-raw-utf8-invalid-origin': ('invalidOrigin', 'HTTP_400', 0, 'empty'),
    'add-raw-utf8-invalid-key-name': ('invalidKeyName', 'HTTP_400', 0, 'empty'),
    'add-raw-utf8-overlong': ('overlong', 'HTTP_400', 0, 'empty'),
    'add-raw-utf8-bom': ('bom', 'HTTP_400', 0, 'empty'),
    'add-raw-utf8-over-limit': ('oversized', 'HTTP_400', 0, 'empty'),
    'add-raw-utf8-non-byte': (None, 'ADD_CHECKPOINT_REQUEST_BYTES', 0, None),
    'add-raw-utf8-non-byte-view': (None, 'ADD_CHECKPOINT_REQUEST_BYTES', 0, None),
    'add-raw-utf8-revoked-proxy': (None, 'ADD_CHECKPOINT_REQUEST_BYTES', 0, None),
    'add-raw-utf8-shadowed-length': ('valid', 'HTTP_200', 1, 'success'),
    'add-raw-utf8-offset-view': ('valid', 'HTTP_200', 1, 'success'),
    'add-raw-utf8-growing-shared-view': ('valid', 'HTTP_200', 1, 'success'),
    'add-raw-utf8-invalid-settings': ('valid', 'ADD_CHECKPOINT_POLICY', 0, None),
}
assert {item['id'] for item in vector['cases']} == set(expected)
for item in vector['cases']:
    assert (item['wire'], item['expected'], item['signerCalls'], item['response']) == expected[item['id']]

print('independent add-checkpoint raw UTF-8 replay: five complete small wires, 1,048,577-byte bound, signed request and 6,218-byte response verified')
