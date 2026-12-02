"""Independently reconstruct raw subtree adapter bytes and verify stored signatures."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root_dir = Path(__file__).resolve().parent.parent
read = lambda name: (root_dir / name).read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
source_bytes = read('vectors/raw-utf8-request.json')
source = json.loads(source_bytes)
vector = json.loads(read('vectors/raw-subtree-adapter.json'))
assert vector['schemaVersion'] == 1 and vector['wireProfile'] == source['wireProfile']
assert vector['sourceRawUtf8VectorSha256'] == sha(source_bytes)

name = source['name'].encode('utf-8')
origin = source['origin'].encode('utf-8')
spki = bytes.fromhex(source['publicSpkiHex'])
assert vector['witness'] == {
    'name': source['name'], 'publicSpkiHex': source['publicSpkiHex'], 'at': source['at'],
    'origin': source['origin'], 'signingInputHex': source['response']['signingInputHex']}
public_key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
leaf = source['leafAscii'].encode('ascii')
root = hashlib.sha256(b'\x00' + leaf).digest()
assert root.hex() == source['rootHex']
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
assert hint.hex() == source['keyHintHex']


def signing_input(timestamp):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp
            + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big')
            + (1).to_bytes(8, 'big') + root)


stamp = source['timestamp'].to_bytes(8, 'big')
checkpoint_input = signing_input(stamp)
assert checkpoint_input.hex() == source['checkpointInputHex']
checkpoint_signature = bytes.fromhex(source['checkpointSignatureHex'])
ml_dsa_87.verify(public_key, checkpoint_input, checkpoint_signature)
root64 = base64.b64encode(root)
note = (origin + b'\n1\n' + root64 + b'\n\n' + '— '.encode() + name + b' '
        + base64.b64encode(hint + stamp + checkpoint_signature) + b'\n')
valid = b'subtree 0 1\n' + root64 + b'\n\n' + note
assert valid.count(b'\xef\xbf\xbd') == 1
offset = valid.index(b'\xef\xbf\xbd')
invalid = valid[:offset] + b'\xff' + valid[offset + 3:]
grown = valid + b'\xff'


def checked_wire(name, actual):
    entry = vector['wires'][name]
    wire = bytes.fromhex(entry['utf8Hex'])
    assert wire == actual and entry['bytes'] == len(actual) and entry['sha256'] == sha(actual)


checked_wire('valid', valid)
checked_wire('invalid', invalid)
checked_wire('grown', grown)
source_cases = {entry['id']: entry for entry in source['cases']}
assert source_cases['raw-utf8-valid']['bytesHex'] == valid.hex()
assert source_cases['raw-utf8-invalid-byte']['bytesHex'] == invalid.hex()
assert vector['growth'] == {
    'viewOffset': 5, 'initialBackingBytes': len(valid) + 5,
    'maxBackingBytes': len(valid) + 6, 'appendedHex': 'ff',
    'admittedBytes': len(valid), 'grownViewBytes': len(grown)}
assert valid.decode('utf-8').encode('utf-8') == valid
for wire_name, wire in [('invalid', invalid), ('grown', grown)]:
    try:
        wire.decode('utf-8', errors='strict')
    except UnicodeDecodeError:
        pass
    else:
        raise AssertionError(wire_name + ' unexpectedly decoded as UTF-8')
assert invalid.decode('utf-8', errors='replace').encode('utf-8') == valid

over_limit = bytes.fromhex(vector['overLimit']['fillHex']) * vector['overLimit']['bytes']
assert vector['overLimit'] == {'fillHex': '61', 'bytes': 1048577, 'sha256': sha(over_limit)}
response = bytes.fromhex(vector['response']['asciiHex'])
assert vector['response']['bytes'] == len(response) == 6173
assert vector['response']['sha256'] == sha(response) == source['response']['wireSha256']
assert response.hex() == source['response']['wireAsciiHex']
assert response.endswith(b'\n') and response.count(b'\n') == 1
signature = base64.b64decode(response[:-1], validate=True)
assert len(signature) == ml_dsa_87.SIGNATURE_SIZE
response_input = signing_input((0).to_bytes(8, 'big'))
assert response_input.hex() == vector['witness']['signingInputHex']
ml_dsa_87.verify(public_key, response_input, signature)

assert [entry['id'] for entry in vector['cases']] == [
    'subtree-raw-callback-single-read', 'subtree-raw-sign-getter-substitution',
    'subtree-raw-growing-shared-view',
    'subtree-raw-invalid-utf8', 'subtree-raw-over-limit']
assert [entry['expected'] for entry in vector['cases']] == [
    'HTTP_200', 'HTTP_200', 'HTTP_200', 'HTTP_400', 'HTTP_400']
assert [entry['signerCalls'] for entry in vector['cases']] == [1, 1, 1, 0, 0]
print('independent raw subtree adapter replay: signed 6,335-byte request, 6,336-byte grown wire, '
      '1,048,577-byte bound and 6,173-byte response verified')
