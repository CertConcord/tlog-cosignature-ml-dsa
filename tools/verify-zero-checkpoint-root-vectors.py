"""Independently rebuild zero-size checkpoint wires and verify their ML-DSA-87 signatures."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root_dir = Path(__file__).resolve().parent.parent
read = lambda name: (root_dir / name).read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
source_bytes = read('vectors/subtree-live-sign.json')
source = json.loads(source_bytes)
vector = json.loads(read('vectors/zero-checkpoint-root.json'))
assert vector['schemaVersion'] == 1 and vector['profile'] == 'C2SP-20261007-MLDSA87-v2'
assert vector['sourceWitnessVectorSha256'] == sha(source_bytes)
assert vector['witness']['name'] == source['witness']['name']
assert vector['witness']['spkiHex'] == source['witness']['spkiHex']
assert vector['witness']['keyIDHex'] == source['witness']['keyIDHex']

name = vector['witness']['name'].encode('utf-8')
origin = vector['origin'].encode('utf-8')
spki = bytes.fromhex(vector['witness']['spkiHex'])
key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
assert hint.hex() == vector['witness']['keyIDHex']
at = int(vector['witness']['at'])
assert 0 < at <= (1 << 64) - 1
stamp = at.to_bytes(8, 'big')
empty_root = sha(b'')
assert empty_root == vector['emptyRootHex']


def signing_input(root, timestamp, start, end):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp
            + bytes([len(origin)]) + origin + start.to_bytes(8, 'big')
            + end.to_bytes(8, 'big') + root)


for case in vector['cases']:
    size, start, end = (int(case[field]) for field in ('treeSize', 'start', 'end'))
    assert start == end and end == size and size in (0, 1)
    root = bytes.fromhex(case['checkpointRootHex'])
    assert len(root) == 32
    if size == 1:
        assert case['id'] == 'nonzero-tree-empty-range'
        assert root == hashlib.sha256(b'\x00' + case['leafAscii'].encode('ascii')).digest()
    signed = signing_input(root, stamp, 0, size)
    assert signed.hex() == case['checkpointSigningInputHex']
    checkpoint_signature = bytes.fromhex(case['checkpointSignatureHex'])
    assert len(checkpoint_signature) == ml_dsa_87.SIGNATURE_SIZE
    ml_dsa_87.verify(key, signed, checkpoint_signature)
    note = (origin + b'\n' + str(size).encode() + b'\n' + base64.b64encode(root) + b'\n\n'
            + '— '.encode('utf-8') + name + b' '
            + base64.b64encode(hint + stamp + checkpoint_signature) + b'\n')
    assert note.hex() == case['checkpointUtf8Hex']
    request = (b'subtree ' + str(start).encode() + b' ' + str(end).encode() + b'\n'
               + base64.b64encode(bytes.fromhex(empty_root)) + b'\n\n' + note)
    assert request.hex() == case['requestUtf8Hex']
    assert len(request) == case['requestBytes'] == 6337
    assert sha(request) == case['requestSha256']
    accepted = size == 1 or root.hex() == empty_root
    assert accepted == (case['id'] != 'noncanonical-zero-checkpoint')
    assert case['expectedVerify'] == ('accepted' if accepted else 'SUBTREE_PROOF')
    assert case['expectedStatus'] == (200 if accepted else 422)
    assert case['expectedSignerCalls'] == (1 if accepted else 0)
    assert case['expectedClientPostCount'] == (1 if accepted else 0)
    if accepted:
        response = bytes.fromhex(case['expectedResponseUtf8Hex'])
        assert len(response) == case['expectedResponseBytes'] == 6173
        assert sha(response) == case['expectedResponseSha256']
        assert response.endswith(b'\n') and response.count(b'\n') == 1
        response_signature = base64.b64decode(response[:-1], validate=True)
        assert len(response_signature) == ml_dsa_87.SIGNATURE_SIZE
        ml_dsa_87.verify(key, signing_input(bytes.fromhex(empty_root), bytes(8), start, end), response_signature)
    else:
        assert case['expectedResponseUtf8Hex'] is None
        assert case['expectedResponseSha256'] is None
        assert case['expectedResponseBytes'] == 0

print('independent empty-range replay: three signed 6,337-byte requests, '
      'two 6,173-byte responses, noncanonical zero-size root rejected before signing')
