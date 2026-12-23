#!/usr/bin/env python3
"""Independently check vectors/mldsa-key-id-collision.json.

Two ML-DSA public keys of one name share the four-byte C2SP key ID. The key ID only
selects a line; the admitted key, its parameter set and the full signature decide.
Key IDs are recomputed from the raw public keys, every signature is verified under
both colliding keys, and each outcome is rebuilt from the wires and admitted keys.
"""

import base64
import hashlib
import json
import re
from pathlib import Path

from pqcrypto.sign import ml_dsa_44, ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads((root / 'vectors/mldsa-key-id-collision.json').read_bytes())
PREFIX = {44: bytes.fromhex('30820532300b06096086480165030403110382052100'),
          87: bytes.fromhex('30820a32300b060960864801650304031303820a2100')}
RAW, SIG = {44: 1312, 87: 2592}, {44: 2420, 87: 4627}
LIB = {44: ml_dsa_44, 87: ml_dsa_87}
TYPE = {44: b'\x06', 87: b'\xff' + b'certconcord/tlog-ml-dsa-87/v1'}
name, origin, service = (vector[key].encode() for key in ('collidingName', 'witnessedOrigin', 'serviceName'))
at, limit = vector['at'], vector['at'] + vector['maxFutureSkew']
tree_root = sha(b'\0' + vector['leafAscii'].encode())
assert tree_root.hex() == vector['rootHex'] and vector['size'] == 1


def key_facts(spki_hex):
    spki = bytes.fromhex(spki_hex)
    for level, prefix in PREFIX.items():
        if spki.startswith(prefix) and len(spki) == len(prefix) + RAW[level]:
            return level, spki[len(prefix):]
    raise AssertionError('not an ML-DSA SPKI')


keys = {label: key_facts(item['spkiHex']) for label, item in vector['keys'].items()}


def key_id(key_name, label):
    level, raw = keys[label]
    return sha(key_name + b'\n' + TYPE[level] + raw)[:4]


for pair in ('44-44', '87-87', '44-87'):
    a, b = pair + '/a', pair + '/b'
    assert f'{keys[a][0]}-{keys[b][0]}' == pair and keys[a][1] != keys[b][1]
    assert key_id(name, a) == key_id(name, b)
    assert key_id(name, a).hex() == vector['keys'][a]['keyIDHex'] == vector['keys'][b]['keyIDHex']
assert key_id(origin, 'witnessedLog').hex() == vector['keys']['witnessedLog']['keyIDHex']
assert keys['service'][0] == keys['witnessedLog'][0] == 87


def message(cosigner, checkpoint_origin, timestamp):
    return (b'subtree/v1\n\0' + bytes([len(cosigner)]) + cosigner + timestamp.to_bytes(8, 'big') + bytes([len(checkpoint_origin)])
            + checkpoint_origin + (0).to_bytes(8, 'big') + (1).to_bytes(8, 'big') + tree_root)


def verifies(label, cosigner, checkpoint_origin, timestamp, signature):
    level, raw = keys[label]
    if len(signature) != SIG[level]:
        return False
    try:
        LIB[level].verify(raw, message(cosigner, checkpoint_origin, timestamp), signature)
        return True
    except Exception:
        return False


wires = {}
for wire_id, item in vector['wires'].items():
    data = bytes.fromhex(item['utf8Hex'])
    assert len(data) == item['bytes'] and sha(data).hex() == item['sha256'], wire_id
    wires[wire_id] = data.decode('utf-8')


def parse_line(text):
    match = re.fullmatch('\u2014 (\\S+) ([A-Za-z0-9+/]+={0,2})', text)
    payload = base64.b64decode(match.group(2), validate=True)
    return match.group(1).encode(), payload[:4], int.from_bytes(payload[4:12], 'big'), payload[12:], text + '\n'


def parse_note(text, expected_origin):
    head, tail = text.split('\n\n', 1)
    assert head.encode() == expected_origin + b'\n1\n' + base64.b64encode(tree_root)
    return head + '\n', [parse_line(line) for line in tail.removesuffix('\n').split('\n')]


# Each colliding key's own signature verifies under that key and fails under the other.
signed_by = {}
for pair in ('44-44', '87-87', '44-87'):
    for signer, other in ('ab', 'ba'):
        _, lines = parse_note(wires[f'log-{pair}-{signer}'].removeprefix('old 0\n\n'), name)
        assert len(lines) == 1
        line_name, line_id, stamp, signature, _ = lines[0]
        assert line_name == name and line_id == key_id(name, f'{pair}/{signer}') and 0 < stamp <= limit
        assert verifies(f'{pair}/{signer}', name, name, stamp, signature)
        assert not verifies(f'{pair}/{other}', name, name, stamp, signature)


def add_checkpoint(case):
    body, lines = parse_note(wires[case['wire']].removeprefix('old 0\n\n'), name)
    if len({(line[0], line[1]) for line in lines}) != len(lines):
        return 'HTTP_400', 0
    retained = []
    for label in case['registered']:
        for line_name, line_id, stamp, signature, text in lines:
            if line_name != name or line_id != key_id(name, label):
                continue
            if not 0 < stamp <= limit or not verifies(label, name, name, stamp, signature):
                return 'HTTP_403', 0
            retained.append(text)
    if not retained:
        return 'HTTP_403', 0
    stored = vector['services'][case['wire']]
    response = bytes.fromhex(stored['responseUtf8Hex']).decode('utf-8')
    line_name, hint, stamp, signature, _ = parse_line(response.removesuffix('\n'))
    spki = bytes.fromhex(vector['keys']['service']['spkiHex'])
    assert line_name == service and stamp == at
    assert hint == sha(b'certconcord/tlog-ml-dsa-87/v1\n' + service + b'\n' + spki)[:4]
    assert verifies('service', service, name, at, signature)
    assert sha((body + '\n' + ''.join(retained) + response).encode()).hex() == stored['monitorNoteSha256']
    return 'HTTP_200', 1


def witness_line(line, label, failure):
    line_name, line_id, stamp, signature, _ = line
    # The colliding line is always selected, so only the signature check separates the keys.
    assert line_name == name and line_id == key_id(name, label) and 0 < stamp <= limit
    return 'VALID' if verifies(label, name, origin, stamp, signature) else failure


def witness_case(case):
    label, entry, text = case['registered'][0], case['entry'], wires[case['wire']]
    assert keys[label][0] == 44
    if entry == 'postAddCheckpoint':
        return witness_line(parse_line(wires[case['response']].removesuffix('\n')), label, 'ADD_CHECKPOINT_SIGNATURE'), 1
    if entry == 'getMonitorCheckpoint':
        _, (log, own) = parse_note(text, origin)
        assert log[:2] == (origin, key_id(origin, 'witnessedLog')) and verifies('witnessedLog', origin, origin, log[2], log[3])
        return witness_line(own, label, 'MONITOR_WITNESS_SIGNATURE'), 1
    head, note = text.split('\n\n', 1)
    assert head.encode() == b'subtree 0 1\n' + base64.b64encode(tree_root)
    _, (own,) = parse_note(note, origin)
    outcome = witness_line(own, label, 'CHECKPOINT_SIGNATURE')
    if outcome != 'VALID' or entry in ('verifySubtreeCheckpoint', 'verifySubtreeRequest'):
        return outcome, 0
    signature = base64.b64decode(wires[case['response']].removesuffix('\n'), validate=True)
    sent = int(entry == 'postSignSubtree')
    if len(signature) != SIG[44]:
        return 'SUBTREE_SIGNATURE_LENGTH', sent
    return ('VALID' if verifies(label, name, origin, 0, signature) else 'SUBTREE_SIGNATURE'), sent


cases = {case['id']: case for case in vector['cases']}
assert len(cases) == len(vector['cases']) == 104
index = {case['id']: case for case in json.loads((root / 'cases.json').read_bytes())['cases']}
for case in cases.values():
    if case['entry'].startswith('processAddCheckpoint'):
        (expected, calls), requests = add_checkpoint(case), 0
    else:
        (expected, requests), calls = witness_case(case), 0
    assert (expected, calls, requests) == (case['expected'], case['signerCalls'], case['requests']), case['id']
    if expected not in ('VALID', 'HTTP_200'):
        assert cases[case['control']]['expected'] in ('VALID', 'HTTP_200') and cases[case['control']]['entry'] == case['entry']
    assert index[case['id']]['expected'] == expected and index[case['id']]['vector'] == 'vectors/mldsa-key-id-collision.json'
rejected = sum('control' in case for case in cases.values())
print(f'ML-DSA key ID collision vectors verified: {len(cases)} cases, {rejected} rejections each with an accepted control')
