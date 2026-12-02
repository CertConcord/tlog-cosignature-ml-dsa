"""Independently verify signed add-checkpoint bytes and state-root cases."""

import contextlib
import hashlib
import io
import json
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent.parent
source = (root / 'vectors/add-state-domain.json').read_bytes()
vector = json.loads((root / 'vectors/add-state-root.json').read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(source) == vector['sourceAddStateDomainVectorSha256']

# The earlier independent verifier reconstructs the RFC 6962 proof and signed
# request and verifies Ed25519 plus ML-DSA-87 without executing JavaScript.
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
assert bytes.fromhex(vector['roots']['old7Hex']) == checked['tree_hash'](checked['leaves'][:7])
assert bytes.fromhex(vector['roots']['wrongHex']) != checked['tree_hash'](checked['leaves'][:7])
assert bytes.fromhex(vector['roots']['shortHex']) == checked['tree_hash'](checked['leaves'][:7])[:31]
assert len(vector['cases']) == 10

expected = {
    'add-state-root-stable': ('7', ['old7', 'old7'], 'HTTP_200', 1, 1),
    'add-state-root-valid-then-wrong': ('7', ['old7', 'wrong'], 'HTTP_200', 1, 1),
    'add-state-root-wrong-then-valid': ('7', ['wrong', 'old7'], 'HTTP_422', 1, 0),
    'add-state-root-short': ('7', ['short'], 'ADD_CHECKPOINT_POLICY', 1, 0),
    'add-state-root-spoofed-buffer': ('7', ['spoof'], 'ADD_CHECKPOINT_POLICY', 1, 0),
    'add-state-root-proxy': ('7', ['proxy'], 'ADD_CHECKPOINT_POLICY', 1, 0),
    'add-state-root-offset-buffer': ('7', ['offset'], 'HTTP_200', 1, 1),
    'add-state-root-conflict': ('8', ['old7'], 'HTTP_409', 1, 0),
    'add-state-root-invalid-conflict': ('8', ['short'], 'ADD_CHECKPOINT_POLICY', 1, 0),
    'add-state-root-zero': ('0', ['unread'], 'HTTP_409', 0, 0),
}
assert {item['id'] for item in vector['cases']} == set(expected)
for item in vector['cases']:
    size, roots, status, reads, signer_calls = expected[item['id']]
    assert (item['stateSize'], item['rootsReturned'], item['expected'], item['rootReads'],
            item['signerCalls']) == (size, roots, status, reads, signer_calls)
    if status == 'ADD_CHECKPOINT_POLICY':
        assert item['expectedResponse'] is None
    elif status == 'HTTP_200':
        assert raw(item['expectedResponse']) == checked['success']
    elif status == 'HTTP_409':
        assert raw(item['expectedResponse']) == f'{size}\n'.encode('ascii')
    else:
        assert status == 'HTTP_422' and raw(item['expectedResponse']) == b''

print('independent state-root replay: 432-byte request, 6,218-byte signed response, 200/409/422 bytes, ten root cases verified')
