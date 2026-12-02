"""Independently reconstruct fixed-span source bytes, wires and case boundaries."""

import base64
import hashlib
import json
import struct
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parents[1]
sha = lambda value: hashlib.sha256(value).hexdigest()
read = lambda path: json.loads((root / path).read_bytes())
vector = read('vectors/native-span.json')
source = {name: read(name) for name in vector['sources']}
for name, expected in vector['sources'].items():
    assert sha((root / name).read_bytes()) == expected

prefix = source['vectors/prefix.json']
proof = source['vectors/proof-buffer.json']
log = source['vectors/log-key-id-buffer.json']
response = source['vectors/response-buffer.json']
context = prefix['context']
name, origin = context['name'].encode(), context['origin'].encode()
message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + struct.pack('>Q', context['timestamp']) +
           bytes([len(origin)]) + origin + struct.pack('>QQ', context['start'], context['end']) +
           bytes.fromhex(context['root']))
assert len(message) == 103 and message.hex() == prefix['input']
spki = bytes.fromhex(prefix['spki'])
assert len(spki) == 2614 and spki[:22] == bytes.fromhex('30820a32300b060960864801650304031303820a2100')
signature = bytes.fromhex(prefix['signature'])
assert len(signature) == ml_dsa_87.SIGNATURE_SIZE == 4627
ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, signature, context=b'')

request = bytes.fromhex(proof['wires']['one']['hex'])
front, note = request.split(b'\n\n', 1)
range_line, root_line, proof_line = front.split(b'\n')
request_root = base64.b64decode(root_line, validate=True)
request_proof = base64.b64decode(proof_line, validate=True)
assert range_line == b'subtree 0 3' and len(request_root) == len(request_proof) == 32
assert request_proof == bytes.fromhex(proof['hashes']['a'])
assert request == (range_line + b'\n' + base64.b64encode(request_root) + b'\n' +
                   base64.b64encode(request_proof) + b'\n\n' + note)
assert len(request) == 6394 and sha(request) == proof['wires']['one']['sha256']

checkpoint = log['checkpointWire'].encode()
assert len(checkpoint) == log['checkpointWireUtf8Bytes'] == 6410
assert sha(checkpoint) == log['checkpointWireSha256']
assert bytes.fromhex(log['inputs']['valid']['hex']) == bytes.fromhex(log['logSignaturePayloadHex'])[:4]
response_signature = bytes.fromhex(response['signatures']['original'])
response_wire = base64.b64encode(response_signature) + b'\n'
assert response_wire == bytes.fromhex(response['wires']['valid']['hex'])
assert len(response_wire) == 6173 and sha(response_wire) == response['wires']['valid']['sha256']

expected = {
    'key-hint': (bytes.fromhex(prefix['keyHint']), 'SPKI_SELECTED', spki, 'NOTE_KEY_ID'),
    'context-root': (bytes.fromhex(context['root']), 'INPUT', message, 'SUBTREE_CONTEXT'),
    'signature-verify': (signature, 'VERIFIED', signature, 'INVALID'),
    'request-root': (request_root, 'REQUEST', request, 'SUBTREE_REQUEST'),
    'request-proof': (request_proof, 'REQUEST', request, 'SUBTREE_REQUEST'),
    'checkpoint-key-id': (bytes.fromhex(log['inputs']['valid']['hex']), 'CHECKPOINT', checkpoint, 'CHECKPOINT_LOG_KEY'),
    'response-signature': (response_signature, 'RESPONSE', response_wire, 'SUBTREE_SIGNATURE_LENGTH'),
}
assert len(vector['entries']) == len(expected) == 7
for item in vector['entries']:
    raw, outcome, output, error = expected.pop(item['id'])
    assert bytes.fromhex(item['sourceHex']) == raw
    assert item['sourceBytes'] == len(raw) and item['sourceSha256'] == sha(raw)
    assert item['output'] == outcome and item['outputSha256'] == sha(output) and item['error'] == error
    if 'outputBytes' in item:
        assert item['outputBytes'] == len(output)
assert not expected
assert len(vector['cases']) == 21
for entry in vector['entries']:
    cases = [item for item in vector['cases'] if item['entry'] == entry['id']]
    assert [item['change'] for item in cases] == ['stable', 'grow', 'shrink']
    for case in cases:
        assert case['id'] == f"native-span-{entry['id']}-{case['change']}"
        assert case['sourceOffset'] == 1
        assert case['sourceBytesAfter'] == entry['sourceBytes'] + {'stable': 0, 'grow': 1, 'shrink': -1}[case['change']]
        assert case['expected'] == (entry['error'] if case['change'] == 'shrink' else 'VALID')
        assert case['output'] == ('NONE' if case['change'] == 'shrink' else entry['output'])
print('Native spans: 7 source byte strings, 3 original wires, ML-DSA-87 verification and 21 adjacent cases independently replayed')
