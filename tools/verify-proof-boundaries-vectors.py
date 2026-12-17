#!/usr/bin/env python3
"""Independently check vectors/proof-boundaries.json.

Consistency: an uncapped RFC 9162 Section 2.1.4.2 verifier accepts both stored
proofs, so the 64-hash proof fails only under the tlog-witness 63-line limit. The
RFC 6962 SUBPROOF length shows honest u64 proofs reach 64 and 65 hashes.

Zero-size tree: for a [0, 0) range, the proof is empty, the node is HASH(), and with
tree size zero the tree hash must also be HASH() (MTC editor's copy #385). One bit
flipped in the tree hash fails while the checkpoint signature stays valid.
"""

import base64
import hashlib
import json
import re
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads((root / 'vectors/proof-boundaries.json').read_bytes())
node = lambda left, right: sha(b'\x01' + left + right)
LIMIT = vector['maxConsistencyProofHashes']
assert LIMIT == 63


def consistent(old_size, new_size, old_root, new_root, proof, limit=None):
    if limit is not None and len(proof) > limit:
        return False
    if old_size == 0 or old_size == new_size:
        return False  # not exercised here
    path = [old_root] + proof if old_size & (old_size - 1) == 0 else proof
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


def subproof_length(m, n, b=True):
    if m == n:
        return 0 if b else 1
    k = 1
    while k * 2 < n:
        k *= 2
    return subproof_length(m, k, b) + 1 if m <= k else subproof_length(m - k, n - k, False) + 1


assert {item['kind'] for item in vector['cases']} == {'consistency', 'zero-tree'}
consistency_cases = [item for item in vector['cases'] if item['kind'] == 'consistency']
zero_cases = [item for item in vector['cases'] if item['kind'] == 'zero-tree']
for item in consistency_cases:
    proof = [bytes.fromhex(value) for value in item['proofHex']]
    old_size, new_size = int(item['oldSize']), int(item['newSize'])
    assert new_size <= 2 ** 64 - 1
    for i, value in enumerate(proof):
        assert value == sha(f'certconcord-proof-boundary-node-{i}'.encode())
    args = (old_size, new_size, bytes.fromhex(item['oldRootHex']), bytes.fromhex(item['newRootHex']), proof)
    assert consistent(*args), item['id']  # every hash equation holds
    assert subproof_length(old_size, new_size) == len(proof), item['id']
    assert ('VALID' if consistent(*args, limit=LIMIT) else 'INVALID') == item['expected'], item['id']
assert [len(item['proofHex']) for item in consistency_cases] == [63, 64]
assert subproof_length(3, 2 ** 63 + 1) == 65

zero = vector['zeroTree']
spki = bytes.fromhex(zero['witnessSpkiHex'])
assert spki[:22] == bytes.fromhex('30820a32300b060960864801650304031303820a2100') and len(spki) == 22 + 2592
name, origin = zero['witnessName'].encode(), zero['origin'].encode()
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki)[:4]
assert hint.hex() == zero['keyHintHex']
empty = sha(b'')


def signed_input(timestamp, size, tree_hash):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big') + bytes([len(origin)])
            + origin + (0).to_bytes(8, 'big') + size.to_bytes(8, 'big') + tree_hash)


flips = 0
for item in zero_cases:
    data = bytes.fromhex(item['request']['utf8Hex'])
    assert len(data) == item['request']['bytes'] and sha(data).hex() == item['request']['sha256']
    match = re.fullmatch(r'subtree 0 0\n([A-Za-z0-9+/=]+)\n\n(\S+)\n0\n([A-Za-z0-9+/=]+)\n\n— (\S+) ([A-Za-z0-9+/=]+)\n', data.decode())
    assert match and match.group(2).encode() == origin and match.group(4).encode() == name
    assert base64.b64decode(match.group(1)) == empty
    tree_hash = base64.b64decode(match.group(3))
    assert tree_hash.hex() == item['rootHex']
    payload = base64.b64decode(match.group(5))
    assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == zero['timestamp'] <= zero['at'] + 30
    ml_dsa_87.verify(spki[22:], signed_input(zero['timestamp'], 0, tree_hash), payload[12:])
    distance = bin(int.from_bytes(tree_hash, 'big') ^ int.from_bytes(empty, 'big')).count('1')
    assert distance in (0, 1)
    flips += distance
    expected = 'VALID' if tree_hash == empty else 'SUBTREE_PROOF'
    assert expected == item['expected'] and item['http'] == ('HTTP_200' if expected == 'VALID' else 'HTTP_422')
    assert item['signerCalls'] == (1 if expected == 'VALID' else 0)
    if expected == 'VALID':
        response = base64.b64decode(bytes.fromhex(item['responseUtf8Hex']).decode().rstrip('\n'), validate=True)
        ml_dsa_87.verify(spki[22:], signed_input(0, 0, empty), response)
assert flips == 2

index = {case['id']: case for case in json.loads((root / 'cases.json').read_bytes())['cases']}
for item in vector['cases']:
    assert index[item['id']]['expected'] == item['expected'] and index[item['id']]['vector'] == 'vectors/proof-boundaries.json'
print('proof boundary vectors verified: 63- and 64-hash proofs satisfy every equation, the 64-hash proof fails only by the 63-line limit; '
      'two one-bit zero-tree root flips fail under valid ML-DSA-87 signatures')
