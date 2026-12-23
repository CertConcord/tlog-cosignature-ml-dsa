"""Independently replay the add-checkpoint signed wire and u64 state domain."""

import contextlib
import hashlib
import io
import json
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent.parent
source = (root / 'vectors/add-state-snapshot.json').read_bytes()
vector = json.loads((root / 'vectors/add-state-domain.json').read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(source) == vector['sourceAddStateVectorSha256']

# The independent Python verifier rebuilds the RFC 6962 proof and signed
# request bytes and checks Ed25519 plus ML-DSA-87 without calling Node.
with contextlib.redirect_stdout(io.StringIO()):
    checked = runpy.run_path(str(root / 'tools/verify-add-state-snapshot-vectors.py'))

def raw(entry):
    data = bytes.fromhex(entry['utf8Hex'])
    assert len(data) == entry['bytes'] and sha(data) == entry['sha256']
    return data

assert raw(vector['request']) == checked['request']
assert raw(vector['success']) == checked['success']
assert vector['request']['bytes'] == 432 and vector['success']['bytes'] == 6218
assert vector['witness'] == checked['vector']['witness']
assert vector['log'] == checked['vector']['log']
assert vector['roots'] == checked['vector']['roots']
assert len(vector['cases']) == 6

for item in vector['cases']:
    size = int(item['stateSize'])
    in_domain = 0 <= size < 2 ** 64
    assert item['signerCalls'] == (1 if size == 7 else 0)
    if not in_domain:
        assert item['expected'] == 'ADD_CHECKPOINT_POLICY'
        assert item['expectedResponse'] is None
        assert raw(item['historicalResponse']) == f'{size}\n'.encode('ascii')
    elif size == 7:
        assert item['expected'] == 'HTTP_200' and item['previousSize'] == '7'
        assert raw(item['expectedResponse']) == checked['success']
    else:
        assert item['expected'] == 'HTTP_409'
        assert raw(item['expectedResponse']) == f'{size}\n'.encode('ascii')

assert {item['stateSize'] for item in vector['cases']} == {
    '-1', '0', '7', '8', '18446744073709551615', '18446744073709551616'}
print('independent add-checkpoint state domain: signed 432-byte request, 6,218-byte success, four valid u64 statuses and two historical invalid conflict bodies verified')
