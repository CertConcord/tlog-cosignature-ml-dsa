#!/usr/bin/env python3
"""Independently check vectors/extension-log-line.json.

A line whose name and key ID match an admitted log key must verify, whether or not the
checkpoint carries extension lines. A verified ML-DSA line then counts only without them,
because its signature does not cover them. Key IDs, signatures and outcomes are recomputed.
"""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_44, ml_dsa_87

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads((root / 'vectors/extension-log-line.json').read_bytes())
source_bytes = (root / vector['sourceVector']).read_bytes()
assert sha(source_bytes).hex() == vector['sourceSha256']
source = json.loads(source_bytes)
origin, witness = vector['origin'].encode(), vector['witnessName'].encode()
at, limit, tree_root = vector['at'], vector['at'] + vector['maxFutureSkew'], bytes.fromhex(vector['rootHex'])
PREFIX = {'ed25519': '302a300506032b6570032100', 'mldsa44': '30820532300b06096086480165030403110382052100',
          'mldsa87': '30820a32300b060960864801650304031303820a2100'}
RAW, SIG = {'ed25519': 32, 'mldsa44': 1312, 'mldsa87': 2592}, {'mldsa44': 2420, 'mldsa87': 4627}
TYPE = {'ed25519': b'\x01', 'mldsa44': b'\x06', 'mldsa87': b'\xff' + b'certconcord/tlog-ml-dsa-87/v1'}
LIB = {'mldsa44': ml_dsa_44, 'mldsa87': ml_dsa_87}
raw = {}
for label, spki in vector['keys'].items():
    kind = 'mldsa87' if label == 'witness' else label
    assert spki.startswith(PREFIX[kind])
    raw[label] = bytes.fromhex(spki[len(PREFIX[kind]):])
    assert len(raw[label]) == RAW[kind]
key_id = {label: sha(origin + b'\n' + TYPE[label] + raw[label])[:4] for label in TYPE}
assert key_id['ed25519'].hex() == source['log']['keyIDHex'] and vector['keys']['ed25519'] == source['log']['spkiHex']


def verifies(kind, public, cosigner, timestamp, signature):
    message = (b'subtree/v1\n\0' + bytes([len(cosigner)]) + cosigner + timestamp.to_bytes(8, 'big') + bytes([len(origin)]) + origin
               + (0).to_bytes(8, 'big') + (1).to_bytes(8, 'big') + tree_root)
    try:
        LIB[kind].verify(public, message, signature)
        return True
    except Exception:
        return False


def payload(line, name):
    prefix = '\u2014 ' + name.decode() + ' '
    assert line.startswith(prefix) and line.endswith('\n')
    return base64.b64decode(line[len(prefix):-1], validate=True)


# Each stored line has the defect that its label names and no other.
for kind in ('mldsa44', 'mldsa87'):
    for variant in ('valid', 'bit-flip', 'one-byte-short', 'timestamp-zero', 'timestamp-future'):
        data = payload(vector['lines'][f'{kind}-{variant}'], origin)
        stamp = int.from_bytes(data[4:12], 'big')
        assert data[:4] == key_id[kind]
        assert stamp == {'timestamp-zero': 0, 'timestamp-future': limit + 1}.get(variant, at)
        assert len(data) == 12 + SIG[kind] - (variant == 'one-byte-short')
        assert verifies(kind, raw[kind], origin, stamp, data[12:]) == (variant not in ('bit-flip', 'one-byte-short'))
witness_payload = payload(vector['lines']['witness'], witness)
witness_spki = bytes.fromhex(vector['keys']['witness'])
assert witness_payload[:4] == sha(b'certconcord/tlog-ml-dsa-87/v1\n' + witness + b'\n' + witness_spki)[:4]
assert int.from_bytes(witness_payload[4:12], 'big') == at and len(witness_payload) == 12 + SIG['mldsa87']
assert verifies('mldsa87', raw['witness'], witness, at, witness_payload[12:])
head = origin.decode() + '\n1\n' + base64.b64encode(tree_root).decode() + '\n'
extension = next(case for case in source['cases'] if case['id'] == 'extension-one')['extensions']
assert vector['bodies'] == {'none': head, 'one': head + ''.join(line + '\n' for line in extension)} and len(extension) == 1


def log_status(case, skip_before_verification=False):
    body, retained = vector['bodies'][case['extension']], []
    for label in case['logKeys']:
        for line in (vector['lines'][name] for name in case['lines'] if name != 'witness'):
            data = payload(line, origin)
            if data[:4] != key_id[label]:
                continue
            if label == 'ed25519':
                if len(data) != 68 or not ed25519.verify(raw[label], body.encode(), data[4:]):
                    return False, []
            else:
                if skip_before_verification and body != head:
                    continue
                stamp = int.from_bytes(data[4:12], 'big')
                if len(data) != 12 + SIG[label] or not 0 < stamp <= limit or not verifies(label, raw[label], origin, stamp, data[12:]):
                    return False, []
                if body != head:
                    continue
            retained.append(line)
    return bool(retained), retained


cases = {case['id']: case for case in vector['cases']}
assert len(cases) == len(vector['cases']) == 120
index = {case['id']: case for case in json.loads((root / 'cases.json').read_bytes())['cases']}
changed = []
for case in cases.values():
    monitor = case['entry'] == 'getMonitorCheckpoint'
    assert ('witness' in case['lines']) == monitor
    wire = ('' if monitor else 'old 0\n\n') + vector['bodies'][case['extension']] + '\n' + ''.join(vector['lines'][name] for name in case['lines'])
    assert len(wire.encode()) == case['wireBytes'] and sha(wire.encode()).hex() == case['wireSha256'], case['id']
    accepted, retained = log_status(case)
    success = 'VALID' if monitor else 'HTTP_200'
    expected = success if accepted else 'MONITOR_LOG_SIGNATURE' if monitor else 'HTTP_403'
    assert (expected, int(accepted and not monitor)) == (case['expected'], case['signerCalls']), case['id']
    if accepted and not monitor:
        note = vector['bodies'][case['extension']] + '\n' + ''.join(retained) + vector['lines']['witness']
        assert sha(note.encode()).hex() == case['monitorNoteSha256']
    if not accepted:
        assert cases[case['control']]['expected'] == success and cases[case['control']]['entry'] == case['entry']
    assert index[case['id']]['expected'] == expected and index[case['id']]['vector'] == 'vectors/extension-log-line.json'
    if log_status(case, skip_before_verification=True)[0] != accepted:
        changed.append(case)
# Skipping the line before verification accepts exactly the invalid lines beside Ed25519 on an extended checkpoint.
assert len(changed) == 24 and all(case['extension'] == 'one' and 'ed25519' in case['logKeys'] and 'control' in case for case in changed)
print(f'Extension log line vectors verified: {len(cases)} cases, {len(changed)} depend on verifying before the extension rule')
