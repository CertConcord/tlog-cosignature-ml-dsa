#!/usr/bin/env python3
"""Independently check vectors/mldsa44-verify-only.json.

ML-DSA-44 keys are admitted only to verify: a log signature under C2SP signed-note
type 0x06 over the raw 1,312-byte key, and an external witness cosignature found by
the same key ID. Both sign the CosignedSubtree input of c2sp.org/tlog-cosignature
with a 2,420-byte signature. Key IDs, lengths and verifiers follow the parameter set,
so ML-DSA-44 and ML-DSA-87 material never verify in each other's place. Every
signature the component emits is ML-DSA-87. Each expected outcome is recomputed here
from the stored wires and SPKIs.
"""

import base64
import hashlib
import json
import re
from pathlib import Path

from pqcrypto.sign import ml_dsa_44, ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads((root / 'vectors/mldsa44-verify-only.json').read_bytes())
PREFIX = {44: bytes.fromhex('30820532300b06096086480165030403110382052100'),
          87: bytes.fromhex('30820a32300b060960864801650304031303820a2100')}
RAW = {44: 1312, 87: 2592}
SIG = {44: 2420, 87: 4627}
LIB = {44: ml_dsa_44, 87: ml_dsa_87}
PRIVATE_TYPE = b'\xff' + b'certconcord/tlog-ml-dsa-87/v1'

origin = vector['origin'].encode()
witness_name = vector['witnessName'].encode()
at, skew = vector['at'], vector['maxFutureSkew']
root_hash = sha(b'\0' + vector['leafAscii'].encode())
assert root_hash.hex() == vector['rootHex'] and vector['size'] == 1


def key_facts(spki_hex):
    spki = bytes.fromhex(spki_hex)
    for level, prefix in PREFIX.items():
        if spki[:len(prefix)] == prefix and len(spki) == len(prefix) + RAW[level]:
            return level, spki[len(prefix):], spki
    raise AssertionError('not an ML-DSA SPKI')


keys = {label: key_facts(item['spkiHex']) for label, item in vector['keys'].items()}
assert [keys[label][0] for label in ('log44', 'log87', 'witness44', 'witness87')] == [44, 87, 44, 87]


def c2sp_id(name, label):
    level, raw, _ = keys[label]
    signature_type = b'\x06' if level == 44 else PRIVATE_TYPE
    return sha(name + b'\n' + signature_type + raw)[:4]


def witness_id(label):
    level, _, spki = keys[label]
    if level == 44:
        return c2sp_id(witness_name, label)
    return sha(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + spki)[:4]


assert c2sp_id(origin, 'log44').hex() == vector['keys']['log44']['keyIDHex']
assert c2sp_id(origin, 'log87').hex() == vector['keys']['log87']['keyIDHex']
assert witness_id('witness44').hex() == vector['keys']['witness44']['keyIDHex']
assert witness_id('witness87').hex() == vector['keys']['witness87']['keyHintHex']
other = sha(origin + b'\n' + b'\x05' + keys['log44'][1])[:4]
assert other.hex() == vector['keys']['log44']['otherTypeKeyIDHex'] and other != c2sp_id(origin, 'log44')


def cosigned_subtree(name, timestamp, start, end, node):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big')
            + bytes([len(origin)]) + origin + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + node)


def verifies(label, message, signature):
    level, raw, _ = keys[label]
    if len(signature) != SIG[level]:
        return False
    try:
        LIB[level].verify(raw, message, signature)
        return True
    except Exception:
        return False


wires = {}
for wire_id, item in vector['wires'].items():
    data = bytes.fromhex(item['utf8Hex'])
    assert len(data) == item['bytes'] and sha(data).hex() == item['sha256'], wire_id
    wires[wire_id] = data.decode('utf-8')


def split_note(note):
    cut = note.index('\n\n')
    body = note[:cut + 1]
    lines = []
    for text in note[cut + 2:-1].split('\n'):
        match = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)', text)
        assert match
        lines.append((match.group(1).encode(), base64.b64decode(match.group(2), validate=True), text + '\n'))
    header = body[:-1].split('\n')
    assert header[0].encode() == origin and header[1] == '1' and base64.b64decode(header[2]) == root_hash
    return body, header[3:], lines


def log_status(note, labels, names=None):
    body, extensions, lines = split_note(note)
    retained = []
    for index, label in enumerate(labels):
        name = (names or {}).get(label, origin)
        key_id = c2sp_id(name, label)
        for line_name, payload, text in lines:
            if line_name != name or payload[:4] != key_id:
                continue
            level = keys[label][0]
            if len(payload) != 4 + 8 + SIG[level]:
                return 'invalid', []
            timestamp = int.from_bytes(payload[4:12], 'big')
            if timestamp == 0 or timestamp > at + skew or not verifies(label, cosigned_subtree(name, timestamp, 0, 1, root_hash), payload[12:]):
                return 'invalid', []
            if extensions:
                continue
            if text not in retained:
                retained.append(text)
    return ('verified' if retained else 'none'), retained


def add_service(case):
    note = wires[case['wire']][len('old 0\n\n'):]
    assert wires[case['wire']].startswith('old 0\n\n')
    status, retained = log_status(note, case['logKeys'])
    if case['witnessKey'] == 'witness44':
        # The add-checkpoint service signs with its witness key, so ML-DSA-44 is refused before signing.
        return ('HTTP_403' if status != 'verified' else 'NOTE_KEY_SCHEME'), 0
    if status != 'verified':
        return 'HTTP_403', 0
    response = bytes.fromhex(case['responseUtf8Hex']).decode('utf-8')
    match = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)\n', response)
    payload = base64.b64decode(match.group(2), validate=True)
    assert match.group(1).encode() == witness_name and payload[:4] == witness_id('witness87')
    assert int.from_bytes(payload[4:12], 'big') == at
    assert verifies('witness87', cosigned_subtree(witness_name, at, 0, 1, root_hash), payload[12:])
    monitor = bytes.fromhex(case['monitorNoteUtf8Hex']).decode('utf-8')
    body, _, _ = split_note(note)
    assert monitor == body + '\n' + ''.join(retained) + response
    return 'HTTP_200', 1


def subtree_checkpoint(case):
    text = wires[case['wire']]
    head, checkpoint = text.split('\n\n', 1)
    assert head == 'subtree 0 1\n' + base64.b64encode(root_hash).decode()
    body, extensions, lines = split_note(checkpoint)
    assert len(lines) == 1
    if extensions:
        return 'SUBTREE_CHECKPOINT_EXTENSIONS'
    name, payload, _ = lines[0]
    label = case['witnessKey']
    if name != witness_name or payload[:4] != witness_id(label):
        return 'SUBTREE_WITNESS_KEY'
    if len(payload) != 4 + 8 + SIG[keys[label][0]]:
        return 'CHECKPOINT_SIGNATURE'
    timestamp = int.from_bytes(payload[4:12], 'big')
    if timestamp == 0:
        return 'CHECKPOINT_TIMESTAMP_ZERO'
    if timestamp > at + skew:
        return 'CHECKPOINT_FUTURE'
    if not verifies(label, cosigned_subtree(witness_name, timestamp, 0, 1, root_hash), payload[12:]):
        return 'CHECKPOINT_SIGNATURE'
    return 'VALID'  # [0, 1) of a one-leaf tree: the node is the root and the proof is empty.


def subtree_response(case):
    signature = base64.b64decode(wires[case['response']].rstrip('\n'), validate=True)
    label = case['witnessKey']
    if len(signature) != SIG[keys[label][0]]:
        return 'SUBTREE_SIGNATURE_LENGTH'
    if not verifies(label, cosigned_subtree(witness_name, 0, 0, 1, root_hash), signature):
        return 'SUBTREE_SIGNATURE'
    return 'VALID'


def add_client(case):
    label = case['witnessKey']
    hint = witness_id(label)
    selected = []
    for text in wires[case['response']][:-1].split('\n'):
        match = re.fullmatch(r'— (\S+) (\S+)', text)
        payload = base64.b64decode(match.group(2), validate=True)
        if match.group(1).encode() == witness_name and payload[:4] == hint:
            selected.append(payload)
    if len(selected) != 1:
        return 'ADD_CHECKPOINT_RESPONSE'
    payload = selected[0]
    timestamp = int.from_bytes(payload[4:12], 'big')
    assert 0 < timestamp <= at + skew
    if not verifies(label, cosigned_subtree(witness_name, timestamp, 0, 1, root_hash), payload[12:]):
        return 'ADD_CHECKPOINT_SIGNATURE'
    return 'VALID'


def monitor_client(case):
    label = case['witnessKey']
    if any(keys[log][2] == keys[label][2] for log in case['logKeys']):
        return 'MONITOR_POLICY', 0
    note = wires[case['wire']]
    names = {log: witness_name for log in case['logKeys'] if log.startswith('witness')}
    if log_status(note, case['logKeys'], names)[0] != 'verified':
        return 'MONITOR_LOG_SIGNATURE', 1
    own = [payload for name, payload, _ in split_note(note)[2] if name == witness_name and payload[:4] == witness_id(label)]
    if len(own) != 1:
        return 'MONITOR_WITNESS_SIGNATURE', 1
    timestamp = int.from_bytes(own[0][4:12], 'big')
    assert 0 < timestamp <= at + skew
    if not verifies(label, cosigned_subtree(witness_name, timestamp, 0, 1, root_hash), own[0][12:]):
        return 'MONITOR_WITNESS_SIGNATURE', 1
    return 'VALID', 1


cases = vector['cases']
assert len(cases) == len({case['id'] for case in cases}) == 63
for case in cases:
    entry = case['entry']
    signer_calls = requests = 0
    if entry.startswith('processAddCheckpoint'):
        expected, signer_calls = add_service(case)
    elif entry.startswith('processSignSubtree'):
        assert keys[case['witnessKey']][0] == 44
        expected = 'NOTE_KEY_SCHEME'  # the stateless service signs, so it admits ML-DSA-87 only
    elif entry in ('verifySubtreeCheckpoint', 'verifySubtreeRequest'):
        expected = subtree_checkpoint(case)
    elif entry in ('verifySubtreeResponse', 'postSignSubtree'):
        expected = subtree_checkpoint(case)
        if expected == 'VALID':
            requests = int(entry == 'postSignSubtree')
            expected = subtree_response(case)
    elif entry == 'postAddCheckpoint':
        expected, requests = add_client(case), 1
    else:
        assert entry == 'getMonitorCheckpoint'
        expected, requests = monitor_client(case)
    assert (expected, signer_calls, requests) == (case['expected'], case['signerCalls'], case['requests']), (case['id'], expected, signer_calls, requests)

# Red control: rejecting every ML-DSA-44 key at admission would change each accepted
# case that names one, so the scope is exercised rather than assumed.
accepted44 = [case['id'] for case in cases if case['expected'] in ('VALID', 'HTTP_200')
              and ('44' in case['witnessKey'] or any('44' in label for label in case.get('logKeys', [])))]
assert len(accepted44) == 12, accepted44
signers = {case['witnessKey'] for case in cases if case['signerCalls']}
assert signers == {'witness87'}

index = {case['id']: case for case in json.loads((root / 'cases.json').read_bytes())['cases']}
for case in cases:
    assert index[case['id']]['expected'] == case['expected'] and index[case['id']]['vector'] == 'vectors/mldsa44-verify-only.json'
print(f'mldsa44 verify-only vectors verified: {len(cases)} cases, {len(accepted44)} ML-DSA-44 acceptances, emitted signatures ML-DSA-87 only')
