"""Independently check signed bytes and size-plus-root atomic state cases."""

import base64
import contextlib
import hashlib
import io
import json
import re
import runpy
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).hexdigest()
source = (root / 'vectors/add-checkpoint.json').read_bytes()
source_root = (root / 'vectors/add-state-root.json').read_bytes()
vector = json.loads((root / 'vectors/add-state-root-cas.json').read_bytes())
assert vector['sourceAddVectorSha256'] == sha(source)
assert vector['sourceStateRootVectorSha256'] == sha(source_root)
base = json.loads(source)
old = json.loads(source_root)

# Both older verifiers rebuild RFC 6962 proofs and authenticated request bytes.
with contextlib.redirect_stdout(io.StringIO()):
    checked = runpy.run_path(str(root / 'tools/verify-add-checkpoint-vectors.py'))
    checked_root = runpy.run_path(str(root / 'tools/verify-add-state-root-vectors.py'))


def raw(entry):
    result = bytes.fromhex(entry['utf8Hex'])
    assert len(result) == entry['bytes'] and sha(result) == entry['sha256']
    return result


first = next(item for item in base['cases'] if item['id'] == 'add-first-cosign-0-to-7')
first_request = raw(vector['wires']['first']['request'])
first_response = raw(vector['wires']['first']['candidateResponse'])
extend_request = raw(vector['wires']['extend']['request'])
extend_response = raw(vector['wires']['extend']['candidateResponse'])
assert first_request == bytes.fromhex(first['wireUtf8Hex']) and len(first_request) == 206
assert first_response == bytes.fromhex(first['responseUtf8Hex']) and len(first_response) == 6218
assert extend_request == raw(old['request']) == checked_root['checked']['request']
assert extend_response == raw(old['success']) == checked_root['checked']['success']
assert len(extend_request) == 432 and len(extend_response) == 6218

roots = {label: bytes.fromhex(value) for label, value in vector['roots'].items()}
assert roots['emptyHex'] == hashlib.sha256(b'').digest() == checked['roots'][0]
assert roots['old7Hex'] == checked['roots'][7]
assert roots['firstNew7Hex'] == checked['roots'][7]
assert roots['extendNew13Hex'] == checked['roots'][13]
assert roots['wrongHex'] != roots['old7Hex'] and len(roots['wrongHex']) == 32
assert vector['storage'] == {'previousRootBytes': 32, 'underlyingBytes': 32, 'byteOffset': 0,
                             'distinctFromNewRoot': True, 'canonicalZeroStableAcrossSigner': True}


def verify_response(request, response, expected_size, expected_root):
    head, separator, note = request.partition(b'\n\n')
    assert separator
    old_size = int(re.fullmatch(rb'old ([0-9]+)', head.split(b'\n')[0]).group(1))
    proof = [base64.b64decode(line, validate=True) for line in head.split(b'\n')[1:]]
    body, separator, log_line = note.partition(b'\n\n')
    assert separator
    origin, size_text, root_text = body.split(b'\n')
    assert origin == vector['log']['origin'].encode('utf-8')
    assert int(size_text) == expected_size
    assert base64.b64decode(root_text, validate=True) == expected_root
    old_root = checked['roots'][old_size]
    assert checked['verify_consistency'](old_size, expected_size, old_root, expected_root, proof)
    line = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', log_line)
    assert line and line.group(1) == origin
    payload = base64.b64decode(line.group(2), validate=True)
    log_spki = bytes.fromhex(vector['log']['ed25519SpkiHex'])
    assert payload[:4] == checked['log_key_id']
    assert checked['ed25519'].verify(log_spki[-32:], body + b'\n', payload[4:])

    line = re.fullmatch(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n', response)
    assert line and line.group(1).decode('utf-8') == vector['witness']['name']
    signed = base64.b64decode(line.group(2), validate=True)
    witness_name = line.group(1)
    spki = bytes.fromhex(vector['witness']['spkiHex'])
    hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + spki).digest()[:4]
    at = vector['witness']['at']
    assert signed[:4] == hint and int.from_bytes(signed[4:12], 'big') == at
    message = (b'subtree/v1\n\0' + bytes([len(witness_name)]) + witness_name + at.to_bytes(8, 'big')
               + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big')
               + expected_size.to_bytes(8, 'big') + expected_root)
    ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, signed[12:])


verify_response(first_request, first_response, 7, roots['firstNew7Hex'])
verify_response(extend_request, extend_response, 13, roots['extendNew13Hex'])

labels = {'empty': 'emptyHex', 'old7': 'old7Hex', 'wrong': 'wrongHex',
          'firstNew7': 'firstNew7Hex', 'extendNew13': 'extendNew13Hex'}
expected = {
    'add-root-cas-same-size-and-root': (True, 'extend'),
    'add-root-cas-same-size-different-root': (False, None),
    'add-root-cas-size-changed': (False, None),
    'add-root-cas-origin-changed': (False, None),
    'add-root-cas-zero-empty-root': (True, 'first'),
    'add-root-cas-zero-changed-root': (False, None),
    'add-root-cas-private-root-copy': (True, 'extend'),
}
assert {item['id'] for item in vector['cases']} == set(expected)
for item in vector['cases']:
    commit, released = expected[item['id']]
    assert item['wire'] in vector['wires']
    assert item['stateSize'] in ('0', '7') and item['signerCalls'] == 1
    assert item['expectedPreviousRoot'] == ('empty' if item['stateSize'] == '0' else 'old7')
    assert item['committed'] == commit and item['releasedResponse'] == released
    assert item['expected'] == ('COMMITTED' if commit else 'DISCARDED')
    if item['stateSize'] == '0':
        assert item['stateRoot'] is None
    else:
        assert item['stateRoot'] == 'old7'
    previous = roots[labels[item['expectedPreviousRoot']]]
    current = roots[labels[item['currentRoot']]]
    same = (item['currentOrigin'] == vector['log']['origin'] and
            int(item['currentSize']) == int(item['stateSize']) and current == previous)
    assert same == commit
    if commit:
        assert raw(vector['wires'][released]['candidateResponse']) == (
            first_response if released == 'first' else extend_response)
    else:
        assert released is None
    if item.get('mutateCallerRootAfterCandidate'):
        assert item['id'] == 'add-root-cas-private-root-copy'
        assert previous != bytes(32) and current == previous

print('independent root CAS replay: 206/432-byte requests, two 6,218-byte signed candidates, seven atomic commit decisions verified')
