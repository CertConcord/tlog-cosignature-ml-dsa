"""Independently derive the witness timestamp outcomes, commit decisions and cosignatures."""

import base64
import contextlib
import hashlib
import io
import json
import runpy
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).hexdigest()
source_bytes = (root / 'vectors/add-checkpoint.json').read_bytes()
zero_bytes = (root / 'vectors/add-zero-root-storage.json').read_bytes()
vector = json.loads((root / 'vectors/witness-timestamp-order.json').read_bytes())
assert vector['sources'] == {'addCheckpointSha256': sha(source_bytes), 'addZeroRootStorageSha256': sha(zero_bytes)}
source, zero = json.loads(source_bytes), json.loads(zero_bytes)
# The base verifier rebuilds the trees and derives the request outcome for a state size.
with contextlib.redirect_stdout(io.StringIO()):
    base = runpy.run_path(str(root / 'tools/verify-add-checkpoint-vectors.py'))
assert vector['log'] == {'origin': source['log']['origin'], 'ed25519SpkiHex': [source['log']['ed25519SpkiHex'], zero['log']['spkiHex']]}
assert vector['witness']['spkiHex'] == source['witness']['spkiHex']
assert vector['witness']['name'].encode() == base['witness_name']
for size, value in vector['rootsHex'].items():
    assert bytes.fromhex(value) == base['roots'][int(size)]


def raw(entry):
    data = bytes.fromhex(entry['utf8Hex'])
    assert len(data) == entry['bytes'] and sha(data) == entry['sha256']
    return data


requests = {name: raw(entry) for name, entry in vector['requests'].items()}
known = {item['wireUtf8Hex'] for item in source['cases']} | {item['utf8Hex'] for item in zero['wires'].values()}
assert all(data.hex() in known for data in requests.values())
responses = {name: raw(entry) for name, entry in vector['responses'].items()}


def checkpoint_size(request):
    return int(request.decode().split('\n\n')[1].split('\n')[1])


for name, response in responses.items():
    request, at = name.split('@')
    at, size = int(at), checkpoint_size(requests[request])
    witness, payload = base['LINE'].match(response.decode().removesuffix('\n')).groups()
    payload = base64.b64decode(payload, validate=True)
    assert witness.encode() == base['witness_name'] and payload[:4] == base['hint']
    assert int.from_bytes(payload[4:12], 'big') == at and len(payload) == 12 + 4627
    origin = base['origin'].encode()
    message = (b'subtree/v1\n\0' + bytes([len(witness)]) + witness.encode() + at.to_bytes(8, 'big') + bytes([len(origin)])
               + origin + bytes(8) + size.to_bytes(8, 'big') + base['roots'][size])
    ml_dsa_87.verify(base['witness_pk'], message, payload[12:])


def request_status(request, state_size):
    """The empty-tree requests are signed by the second log key; the base verifier knows the first."""
    if request.hex() not in {item['utf8Hex'] for item in zero['wires'].values()}:
        return base['expected_status'](request.decode(), state_size)
    head, body, line = request.decode().split('\n\n')
    name, payload = base['LINE'].match(line.removesuffix('\n')).groups()
    payload, key = base64.b64decode(payload, validate=True), bytes.fromhex(zero['log']['spkiHex'])[-32:]
    assert head == 'old 0' and state_size == 0 and name == base['origin'] == body.split('\n')[0] and body.split('\n')[1] == '0'
    assert payload[:4] == hashlib.sha256(name.encode() + b'\n\x01' + key).digest()[:4]
    assert base['ed25519'].verify(key, (body + '\n').encode(), payload[4:])
    return 200 if base64.b64decode(body.split('\n')[2], validate=True) == hashlib.sha256(b'').digest() else 422


def derive(request, state_size, spec, at):
    """Return the outcome and whether the state timestamp was needed."""
    status = request_status(request, state_size)
    if status in (400, 403, 404):
        return f'HTTP_{status}', 0
    if spec['type'] != 'bigint':
        return 'ADD_CHECKPOINT_POLICY', 1
    recorded = int(spec['value'])
    if not 0 <= recorded < 2 ** 64 or (recorded == 0 and state_size != 0):
        return 'ADD_CHECKPOINT_POLICY', 1
    if status == 200 and at < recorded:
        return 'ADD_CHECKPOINT_CLOCK', 1
    return f'HTTP_{status}', 1


used = set()
for item in vector['cases']:
    outcome, reads = derive(requests[item['request']], item['stateSize'], item['stateTimestamp'], item['at'])
    signed = outcome == 'HTTP_200'
    assert (outcome, reads, int(signed)) == (item['expected'], item['timestampReads'], item['signerCalls']), item['id']
    assert item['response'] == (f"{item['request']}@{item['at']}" if signed else None)
    used.add(item['response'])

for item in vector['commitCases']:
    start = int(item['stateTimestamp'])
    state = (item['stateSize'], start)
    times = [start]
    for index, committed in zip(item['order'], item['committed'], strict=True):
        candidate = item['candidates'][index]
        assert derive(requests[candidate['request']], item['stateSize'], {'type': 'bigint', 'value': str(start)},
                      candidate['at']) == ('HTTP_200', 1)
        assert candidate['response'] == f"{candidate['request']}@{candidate['at']}"
        used.add(candidate['response'])
        # The root is fixed by the size here, so size and time identify the compared state.
        assert (state == (item['stateSize'], start)) is committed, item['id']
        if committed:
            state = (checkpoint_size(requests[candidate['request']]), candidate['at'])
            times.append(candidate['at'])
    assert state == (item['finalSize'], int(item['finalTimestamp'])) and times == sorted(times)
    assert item['expected'] == ('COMMITTED' if item['committed'][-1] else 'DISCARDED')
assert used - {None} == set(responses)
ids = [item['id'] for item in vector['cases'] + vector['commitCases']]
assert len(ids) == len(set(ids)) and len(vector['cases']) == 35 and len(vector['commitCases']) == 4

print(f"independent witness timestamp replay: {len(vector['cases'])} exchange outcomes, {len(vector['commitCases'])} commit orders "
      f"and {len(responses)} ML-DSA-87 checkpoint cosignatures verified")
