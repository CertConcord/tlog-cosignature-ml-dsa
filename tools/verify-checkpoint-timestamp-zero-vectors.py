"""Independent Python replay of the zero-timestamp checkpoint cosignature vectors."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent
vector = json.loads((ROOT / 'vectors/checkpoint-timestamp-zero.json').read_bytes())
sha = lambda *parts: hashlib.sha256(b''.join(parts)).digest()
assert sha((ROOT / 'vectors/subtree-live-sign.json').read_bytes()).hex() == vector['sources']['sourceLiveVectorSha256']


def split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def tree_hash(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return sha(b'\x01', tree_hash(leaves[:k]), tree_hash(leaves[k:]))


size = vector['size']
leaves = [sha(b'\x00', (vector['leafPrefixAscii'] + str(i)).encode('ascii')) for i in range(size)]
root = tree_hash(leaves)
assert root.hex() == vector['rootHex']
name = vector['witness']['name'].encode()
origin = vector['origin'].encode()
spki = bytes.fromhex(vector['witness']['spkiHex'])
public_key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n', name, b'\n', spki)[:4]
assert hint.hex() == vector['witness']['keyHintHex']


def cosigned_subtree(start, end, timestamp):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big') + bytes([len(origin)]) + origin
            + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + root)


checkpoint_zero = cosigned_subtree(0, size, 0)
subtree = cosigned_subtree(0, size, 0)
checkpoint_fresh = cosigned_subtree(0, size, vector['witness']['at'])
# The zero-timestamp checkpoint input and the [0, size) subtree input are the same bytes.
assert checkpoint_zero == subtree and checkpoint_zero.hex() == vector['zero']['signedInputHex'] == vector['subtreeInputHex']
assert checkpoint_fresh.hex() == vector['fresh']['signedInputHex'] and checkpoint_fresh != subtree
zero_sig = bytes.fromhex(vector['zero']['signatureHex'])
fresh_sig = bytes.fromhex(vector['fresh']['signatureHex'])
ml_dsa_87.verify(public_key, subtree, zero_sig)
ml_dsa_87.verify(public_key, checkpoint_fresh, fresh_sig)

for label, timestamp, sig in (('zero', 0, zero_sig), ('fresh', vector['witness']['at'], fresh_sig)):
    line = '— '.encode() + name + b' ' + base64.b64encode(hint + timestamp.to_bytes(8, 'big') + sig) + b'\n'
    note = origin + b'\n' + str(size).encode() + b'\n' + base64.b64encode(root) + b'\n\n' + line
    assert sha(note).hex() == vector[label]['noteSha256'], label

for case in vector['cases']:
    rejected = case['timestamp'] == 0
    expected = 'VALID' if not rejected else ('HTTP_403' if case['target'] == 'processSignSubtree' else 'CHECKPOINT_TIMESTAMP_ZERO')
    assert case['expected'] == expected, case['id']
print('independent timestamp-zero replay: zero-timestamp checkpoint input equals the [0, size) subtree input, '
      'both ML-DSA-87 signatures verify, five verifier outcomes re-derived')
