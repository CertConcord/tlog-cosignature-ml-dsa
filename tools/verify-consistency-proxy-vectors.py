"""Check RFC 6962 bytes and ordinary expectations for the proxy input matrix."""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
raw = (root / 'vectors/consistency-proxy.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector = json.loads(raw)
sources = json.loads((root / 'sources.json').read_bytes())
rfc = next(item for item in sources['sources'] if item['id'] == 'rfc6962MerkleHash')
assert vector['source'] == {'id': rfc['id'], 'sha256': rfc['sha256']}
assert rfc['sha256'] == '08fdf31c10b9f20872a65c027a9fe8cee27280f930120784241a57de744752af'

leaf_data = [bytes.fromhex(value) for value in vector['leafDataHex']]
assert leaf_data == [b'consistency-leaf-0', b'consistency-leaf-1']
leaves = [hashlib.sha256(b'\x00' + value).digest() for value in leaf_data]
roots = [hashlib.sha256(b'').digest(), leaves[0],
         hashlib.sha256(b'\x01' + leaves[0] + leaves[1]).digest()]
expected = {
    'ordinary-zero-empty': (0, 0, [], 'none', True),
    'ordinary-zero-growth': (0, 1, [], 'none', True),
    'ordinary-one-two': (1, 2, [leaves[1]], 'none', True),
    'ordinary-one-equal': (1, 1, [], 'none', True),
    'old-root-active-proxy': (0, 0, [], 'oldRootActive', False),
    'old-root-revoked-proxy': (0, 0, [], 'oldRootRevoked', False),
    'new-root-active-proxy': (0, 0, [], 'newRootActive', False),
    'new-root-revoked-proxy': (0, 0, [], 'newRootRevoked', False),
    'proof-array-active-proxy': (1, 2, [leaves[1]], 'proofArrayActive', False),
    'proof-array-revoked-proxy': (1, 2, [leaves[1]], 'proofArrayRevoked', False),
    'proof-node-active-proxy': (1, 2, [leaves[1]], 'proofNodeActive', False),
    'proof-node-revoked-proxy': (1, 2, [leaves[1]], 'proofNodeRevoked', False),
    'proof-array-sparse': (1, 2, [leaves[1]], 'sparseProof', False),
    'proof-node-getter-once': (1, 2, [leaves[1]], 'nodeGetterOnce', True),
    'proof-array-grows-during-read': (1, 2, [leaves[1]], 'proofGrowsDuringRead', True),
    'proof-array-shrinks-during-read': (1, 2, [leaves[1]], 'proofShrinksDuringRead', False),
}
cases = {item['id']: item for item in vector['cases']}
assert len(cases) == len(vector['cases']) == len(expected)
for case_id, (old_size, new_size, proof, mode, accepted) in expected.items():
    item = cases[case_id]
    assert (int(item['oldSize']), int(item['newSize']), item['inputMode']) == (old_size, new_size, mode)
    assert bytes.fromhex(item['oldRootHex']) == roots[old_size]
    assert bytes.fromhex(item['newRootHex']) == roots[new_size]
    assert [bytes.fromhex(value) for value in item['proofHex']] == proof
    assert (item['expected'] == 'VALID') is accepted

print(f'Verified RFC 6962 roots and ordinary proof bytes plus {len(cases)} matrix expectations; Node tests exercise input modes')
