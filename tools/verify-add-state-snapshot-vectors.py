"""Independently check signed add-checkpoint bytes and state-snapshot cases."""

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
vector = json.loads((root / 'vectors/add-state-snapshot.json').read_bytes())
source = (root / 'vectors/add-checkpoint.json').read_bytes()
base = json.loads(source)
sha = lambda *parts: hashlib.sha256(b''.join(parts)).digest()
assert sha(source).hex() == vector['sourceAddVectorSha256']
request = bytes.fromhex(vector['requestUtf8Hex'])
success = bytes.fromhex(vector['successUtf8Hex'])
conflict = bytes.fromhex(vector['conflictUtf8Hex'])
for key, raw in (('request', request), ('success', success), ('conflict', conflict)):
    assert len(raw) == vector[key + 'Bytes']
    assert sha(raw).hex() == vector[key + 'Sha256']
source_case = next(case for case in base['cases'] if case['id'] == 'add-extend-7-to-13')
assert request == bytes.fromhex(source_case['wireUtf8Hex'])
assert success == bytes.fromhex(source_case['responseUtf8Hex'])
assert conflict == b'8\n'

def split(size):
    power = 1
    while power * 2 < size:
        power *= 2
    return power

def tree_hash(leaves):
    if not leaves:
        return sha()
    if len(leaves) == 1:
        return leaves[0]
    power = split(len(leaves))
    return sha(b'\x01', tree_hash(leaves[:power]), tree_hash(leaves[power:]))

def subproof(old, leaves, complete):
    size = len(leaves)
    if old == size:
        return [] if complete else [tree_hash(leaves)]
    power = split(size)
    if old <= power:
        return subproof(old, leaves[:power], complete) + [tree_hash(leaves[power:])]
    return subproof(old - power, leaves[power:], False) + [tree_hash(leaves[:power])]

leaves = [sha(b'\x00', (base['leafPrefixAscii'] + str(i)).encode()) for i in range(base['leafCount'])]
roots = vector['roots']
for size, label in ((7, 'old7Hex'), (8, 'alternate8Hex'), (13, 'new13Hex')):
    assert tree_hash(leaves[:size]).hex() == roots[label]
proof = subproof(7, leaves[:13], True)
pre, separator, note = request.partition(b'\n\n')
assert separator and pre == b'old 7\n' + b'\n'.join(base64.b64encode(item) for item in proof)
body, separator, log_line = note.partition(b'\n\n')
assert separator and log_line.endswith(b'\n')
origin, size_text, root_text = body.split(b'\n')
assert origin == vector['log']['origin'].encode() and size_text == b'13'
assert base64.b64decode(root_text, validate=True).hex() == roots['new13Hex']
assert request == b'old 7\n' + b'\n'.join(base64.b64encode(item) for item in proof) + b'\n\n' + body + b'\n\n' + log_line

spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
log_spki = bytes.fromhex(vector['log']['spkiHex'])
log_id = sha(origin, b'\n\x01', log_spki[-32:])[:4]
assert log_id.hex() == vector['log']['keyIDHex']
line_match = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', log_line)
assert line_match and line_match.group(1) == origin
log_payload = base64.b64decode(line_match.group(2), validate=True)
assert log_payload[:4] == log_id
assert ed25519.verify(log_spki[-32:], body + b'\n', log_payload[4:])

response_match = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', success)
assert response_match and response_match.group(1) == vector['witness']['name'].encode()
payload = base64.b64decode(response_match.group(2), validate=True)
assert base64.b64encode(payload) == response_match.group(2)
witness_name = vector['witness']['name'].encode()
witness_spki = bytes.fromhex(vector['witness']['spkiHex'])
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n', witness_name, b'\n', witness_spki)[:4]
assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == vector['witness']['at']
message = (b'subtree/v1\n\0' + bytes([len(witness_name)]) + witness_name +
           vector['witness']['at'].to_bytes(8, 'big') + bytes([len(origin)]) + origin +
           (0).to_bytes(8, 'big') + (13).to_bytes(8, 'big') + bytes.fromhex(roots['new13Hex']))
ml_dsa_87.verify(witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, payload[12:])
assert len(payload[12:]) == ml_dsa_87.SIGNATURE_SIZE

cases = {item['id']: item for item in vector['cases']}
assert set(cases) == {'add-state-ordinary-size-7', 'add-state-changing-size-7-then-99',
                      'add-state-conflict-size-8-then-7', 'add-state-invalid-size-string'}
assert all(item['response'] == 'success' and item['previousSize'] == '7' and item['signerCalls'] == 1
           for item in (cases['add-state-ordinary-size-7'], cases['add-state-changing-size-7-then-99']))
assert cases['add-state-changing-size-7-then-99']['stateSizeReads'] == ['7']
assert cases['add-state-conflict-size-8-then-7']['stateSizeReads'] == ['8']
assert cases['add-state-conflict-size-8-then-7']['response'] == 'conflict'
assert cases['add-state-conflict-size-8-then-7']['signerCalls'] == 0
assert cases['add-state-invalid-size-string']['response'] == 'none'
assert cases['add-state-invalid-size-string']['signerCalls'] == 0
print('independent add-checkpoint state replay: 432-byte request, RFC 6962 proof, Ed25519 and ML-DSA-87 signatures, 200/409 bytes, four state cases verified')
