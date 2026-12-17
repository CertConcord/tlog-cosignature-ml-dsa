#!/usr/bin/env python3
"""Independently check the ML-DSA-87 log-key add-checkpoint vectors.

An ML-DSA-87 log signature is the log's own timestamped checkpoint cosignature
over CosignedSubtree [0, size) (C2SP tlog-checkpoint and tlog-cosignature), with
the key name as cosigner name and the C2SP signed-note key ID under type
0xff || "certconcord/tlog-ml-dsa-87/v1" over the raw public key. It does not
cover extension lines and is not counted when the checkpoint carries any.
"""

import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)

sha = lambda data: hashlib.sha256(data).digest()
PRIVATE_TYPE = b'\xff' + b'certconcord/tlog-ml-dsa-87/v1'
SPKI87 = bytes.fromhex('30820a32300b060960864801650304031303820a2100')
SPKI44 = bytes.fromhex('30820532300b06096086480165030403110382052100')
SPKIED = bytes.fromhex('302a300506032b6570032100')


def raw_key(spki, prefix, length):
    assert spki[:len(prefix)] == prefix and len(spki) == len(prefix) + length
    return spki[len(prefix):]


def ml_ok(public_key, message, signature):
    if len(signature) != ml_dsa_87.SIGNATURE_SIZE:
        return False
    try:
        ml_dsa_87.verify(public_key, message, signature)
        return True
    except Exception:
        return False


def cosigned_subtree(name, timestamp, origin, size, root_hash):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big')
            + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + size.to_bytes(8, 'big') + root_hash)


vector = json.loads((root / 'vectors/mldsa87-log-key.json').read_bytes())
assert bytes.fromhex(vector['signatureTypeHex']) == PRIVATE_TYPE
origin = vector['origin'].encode()
witness_name = vector['witnessName'].encode()
at, skew = vector['at'], vector['maxFutureSkew']
leaf = vector['leafAscii'].encode()
root_hash = sha(b'\0' + leaf)
assert root_hash.hex() == vector['rootHex'] and vector['size'] == 1

log_raw = raw_key(bytes.fromhex(vector['keys']['mldsa87']['spkiHex']), SPKI87, 2592)
ed_raw = raw_key(bytes.fromhex(vector['keys']['ed25519']['spkiHex']), SPKIED, 32)
mldsa44_raw = raw_key(bytes.fromhex(vector['keys']['mldsa44']['spkiHex']), SPKI44, 1312)
mldsa44_id = sha(origin + b'\n' + b'\x06' + mldsa44_raw)[:4]
witness_spki = bytes.fromhex(vector['keys']['witness']['spkiHex'])
witness_raw = raw_key(witness_spki, SPKI87, 2592)
log_id = sha(origin + b'\n' + PRIVATE_TYPE + log_raw)[:4]
ed_id = sha(origin + b'\n' + b'\x01' + ed_raw)[:4]
witness_hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + witness_spki)[:4]
assert log_id.hex() == vector['keys']['mldsa87']['keyIDHex']
assert ed_id.hex() == vector['keys']['ed25519']['keyIDHex']
assert witness_hint.hex() == vector['keys']['witness']['keyHintHex']
wrong = vector['keys']['mldsa87']['wrongKeyIDs']
assert wrong['spki'] == sha(origin + b'\n' + PRIVATE_TYPE + bytes.fromhex(vector['keys']['mldsa87']['spkiHex']))[:4].hex()
assert wrong['legacyHint'] == sha(b'certconcord/tlog-ml-dsa-87/v1\n' + origin + b'\n' + bytes.fromhex(vector['keys']['mldsa87']['spkiHex']))[:4].hex()
assert wrong['markerFe'] == sha(origin + b'\n' + b'\xfe' + PRIVATE_TYPE[1:] + log_raw)[:4].hex()
assert len({log_id.hex(), *wrong.values()}) == 4


def parse(wire):
    assert wire.startswith('old 0\n\n')
    note = wire[len('old 0\n\n'):]
    cut = note.index('\n\n')
    body = note[:cut + 1]
    lines = []
    for line in note[cut + 2:-1].split('\n'):
        match = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)', line)
        assert match
        payload = base64.b64decode(match.group(2), validate=True)
        lines.append((match.group(1), payload, line + '\n'))
    return body, lines


def log_status(body, lines, labels):
    header = body.split('\n')
    assert header[0] == vector['origin'] and header[1] == '1' and base64.b64decode(header[2]) == root_hash
    extensions = len(header) > 4
    retained = []
    for label in labels:
        key_id = ed_id if label == 'ed25519' else log_id
        for name, payload, line in lines:
            if name.encode() != origin or payload[:4] != key_id:
                continue
            if label == 'ed25519':
                if len(payload) != 68 or not ed25519.verify(ed_raw, body.encode(), payload[4:]):
                    return 'invalid', []
            else:
                if extensions:
                    continue
                if len(payload) != 4 + 8 + 4627:
                    return 'invalid', []
                timestamp = int.from_bytes(payload[4:12], 'big')
                if timestamp == 0 or timestamp > at + skew:
                    return 'invalid', []
                if not ml_ok(log_raw, cosigned_subtree(origin, timestamp, origin, 1, root_hash), payload[12:]):
                    return 'invalid', []
            if line not in retained:
                retained.append(line)
    return ('verified' if retained else 'none'), retained


outcomes = {}
for case in vector['cases']:
    wire = bytes.fromhex(case['requestUtf8Hex']).decode('utf-8')
    assert len(wire.encode()) == case['requestBytes']
    labels = case['logKeys']
    body, lines = parse(wire)
    if 'witnessAsLog' in labels:
        expected = 'ADD_CHECKPOINT_POLICY'
    elif 'mldsa44' in labels:
        # A verify-only ML-DSA-44 log key is admitted under type 0x06; no line here carries its key ID.
        assert labels == ['mldsa44']
        assert not any(name.encode() == origin and payload[:4] == mldsa44_id for name, payload, _ in lines)
        expected = 'HTTP_403'
    else:
        status, retained = log_status(body, lines, labels)
        expected = 'HTTP_200' if status == 'verified' else 'HTTP_403'
    assert expected == case['expected'], (case['id'], expected)
    outcomes[case['id']] = expected
    if expected != 'HTTP_200':
        assert 'responseUtf8Hex' not in case
        continue
    response = bytes.fromhex(case['responseUtf8Hex']).decode('utf-8')
    match = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)\n', response)
    assert match and match.group(1).encode() == witness_name
    payload = base64.b64decode(match.group(2), validate=True)
    assert payload[:4] == witness_hint and int.from_bytes(payload[4:12], 'big') == at
    assert ml_ok(witness_raw, cosigned_subtree(witness_name, at, origin, 1, root_hash), payload[12:])
    assert bytes.fromhex(case['monitorNoteUtf8Hex']).decode('utf-8') == body + '\n' + ''.join(retained) + response

# Positive controls for the negative wires: these signatures verify under their own
# key or input, so only the rule named by each case rejects them.
by_id = {case['id']: parse(bytes.fromhex(case['requestUtf8Hex']).decode('utf-8')) for case in vector['cases']}
for case_id in ('log-mldsa87-key-id-from-spki', 'log-mldsa87-key-id-from-legacy-hint', 'log-mldsa87-key-id-marker-fe',
                'log-mldsa87-with-extension-line', 'log-mldsa87-timestamp-future', 'log-mldsa87-timestamp-zero'):
    _, [(name, payload, _)] = by_id[case_id]
    timestamp = int.from_bytes(payload[4:12], 'big')
    assert ml_ok(log_raw, cosigned_subtree(origin, timestamp, origin, 1, root_hash), payload[12:]), case_id
_, [(name, payload, _)] = by_id['log-mldsa87-other-name']
assert name == 'log.example/other'
assert ml_ok(log_raw, cosigned_subtree(name.encode(), int.from_bytes(payload[4:12], 'big'), origin, 1, root_hash), payload[12:])
_, [(name, payload, _)] = by_id['log-witness-cosignature-not-log-signature']
assert name.encode() == witness_name and payload[:4] == witness_hint
assert ml_ok(witness_raw, cosigned_subtree(witness_name, int.from_bytes(payload[4:12], 'big'), origin, 1, root_hash), payload[12:])
assert len(by_id['log-mldsa44-signature-under-mldsa87-key-id'][1][0][1]) == 4 + 8 + 2420

# Red controls: each rule removed or changed alters a recorded outcome.
def mutated(rule):
    global log_status
    original = log_status
    def changed(body, lines, labels):
        header = body.split('\n')
        extensions = len(header) > 4 and rule != 'count-extensions'
        retained = []
        for label in labels:
            if rule == 'ed25519-only' and label != 'ed25519':
                continue
            key_id = ed_id if label == 'ed25519' else (sha(origin + b'\n' + PRIVATE_TYPE + bytes.fromhex(vector['keys']['mldsa87']['spkiHex']))[:4] if rule == 'spki-key-id' else log_id)
            for name, payload, line in lines:
                if name.encode() != origin or payload[:4] != key_id:
                    continue
                if label == 'ed25519':
                    if len(payload) != 68 or not ed25519.verify(ed_raw, body.encode(), payload[4:]):
                        return 'invalid', []
                else:
                    if extensions:
                        continue
                    if len(payload) != 4 + 8 + 4627:
                        return 'invalid', []
                    timestamp = int.from_bytes(payload[4:12], 'big')
                    signed = 0 if rule == 'no-timestamp' else timestamp
                    if timestamp == 0 or timestamp > at + skew or not ml_ok(log_raw, cosigned_subtree(origin, signed, origin, 1, root_hash), payload[12:]):
                        return 'invalid', []
                if line not in retained:
                    retained.append(line)
        return ('verified' if retained else 'none'), retained
    results = {}
    for case in vector['cases']:
        labels = case['logKeys']
        if 'mldsa44' in labels or 'witnessAsLog' in labels:
            continue
        body, lines = parse(bytes.fromhex(case['requestUtf8Hex']).decode('utf-8'))
        status, _ = changed(body, lines, labels)
        results[case['id']] = 'HTTP_200' if status == 'verified' else 'HTTP_403'
    return results


red = {}
for rule in ('ed25519-only', 'spki-key-id', 'no-timestamp', 'count-extensions'):
    changed = mutated(rule)
    red[rule] = sorted(case_id for case_id, value in changed.items() if value != outcomes[case_id])
    assert red[rule], rule
assert 'log-mldsa87-with-extension-line' in red['count-extensions']

case_index = {case['id']: case for case in json.loads((root / 'cases.json').read_bytes())['cases']}
for case in vector['cases']:
    assert case_index[case['id']]['expected'] == case['expected']
    assert case_index[case['id']]['vector'] == 'vectors/mldsa87-log-key.json'
print('mldsa87 log key vectors verified:', len(vector['cases']), 'cases;', ', '.join(f'{k}: {len(v)} changed' for k, v in red.items()))
