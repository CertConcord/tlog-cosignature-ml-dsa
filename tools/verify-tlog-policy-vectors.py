#!/usr/bin/env python3
"""Independently check vectors/tlog-policy.json.

Expands every policy and note, parses verifier keys and policy files, verifies each
matching signature and counts the quorum without the Node reference. The outcome of
a case is derived first and compared with the stored one afterwards. Sources: C2SP
tlog-policy.md at 09f3e519, signed-note, tlog-checkpoint and tlog-cosignature v1.1.0.
"""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
Refused, verifier_key, parse_policy, check_note = shared.Refused, shared.verifier_key, shared.parse_policy, shared.check_note
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads((root / 'vectors/tlog-policy.json').read_bytes())
for path, digest in vector['sourceVectors'].items():
    assert sha((root / path).read_bytes()).hex() == digest, path
source = json.loads((root / 'vectors/extension-log-line.json').read_bytes())
assert vector['bodies'] == source['bodies'] and vector['rootHex'] == source['rootHex'] and vector['defaultMaxFutureSkew'] == 30
for body in vector['bodies'].values():
    lines = body.split('\n')
    assert lines[:2] == [vector['origin'], str(vector['size'])] and base64.b64decode(lines[2]).hex() == vector['rootHex']
for line_id, line in vector['lines'].items():
    if line_id in source['lines']:
        assert line == source['lines'][line_id], line_id


def filler(kind, index):
    name = f'filler-{kind}-{index}.example'.encode()
    signature_type, length = (b'\x01', 32) if kind == 'log' else (b'\x06', 1312)
    raw = hashlib.shake_256(name).digest(length)
    key_id = sha(name + b'\n' + signature_type + raw)[:4].hex().encode()
    return name + b'+' + key_id + b'+' + base64.b64encode(signature_type + raw)


def expand(policy):
    out = []
    for item in policy['lines']:
        if isinstance(item, str):
            for key, value in vector['vkeys'].items():
                item = item.replace(f'<{key}>', value)
            out.append(item.encode('latin-1'))
        elif 'fillLogs' in item:
            out += [b'log ' + filler('log', i) for i in range(item['fillLogs'])]
        elif 'fillWitnesses' in item:
            out += [b'witness fill%d ' % i + filler('witness', i) for i in range(item['fillWitnesses'])]
        else:
            previous = item['first'].encode()
            for i in range(item['chain']):
                out.append(b'group chain%d all ' % i + previous)
                previous = b'chain%d' % i
    data = b'\n'.join(out) + policy.get('end', '\n').encode()
    if 'padTo' in policy:
        data += b'#' + b'x' * (policy['padTo'] - len(data) - 2) + b'\n'
        assert len(data) == policy['padTo']
    return data


kinds = {}
for case in vector['cases']:
    counted, rejected, signed_logs, outcome, policy = [], [], [], 'VALID', None
    try:
        if case['kind'] == 'vkey':
            verifier_key(case['text'].encode(), case['role'])
        else:
            data = expand(case['policy'])
            assert sha(data).hex() == case['policySha256'], case['id']
            policy = parse_policy(data, count_ml_dsa_44=count_for(case))
            if case['kind'] == 'checkpoint':
                note = vector['bodies'][case['note']['body']] + '\n' + ''.join(vector['lines'][i] for i in case['note']['lines'])
                note += ''.join(f'\u2014 unknown-{i}.example AAAAAAA=\n' for i in range(case['note'].get('unknownLines', 0)))
                assert sha(note.encode()).hex() == case['noteSha256'], case['id']
                outcome, counted, rejected, signed_logs = check_note(note, policy, case['settings'])
    except Refused as error:
        outcome = str(error)
    assert outcome == case['expected'], (case['id'], outcome, case['expected'])
    kinds[case['kind']] = kinds.get(case['kind'], 0) + 1
    if case['kind'] != 'checkpoint':
        continue
    assert [item['name'] for item in counted] == case['counted'], case['id']
    assert [[item['name'], item['reason']] for item in rejected] == case['notCounted'], case['id']
    if outcome == 'VALID':
        assert case['result'] == {
            'origin': vector['origin'], 'size': vector['size'], 'rootHex': vector['rootHex'],
            'quorum': policy[3].decode('latin-1'), 'quorumNone': policy[3] == b'none',
            'logs': signed_logs, 'witnesses': counted, 'notCounted': rejected}, case['id']
print('tlog-policy vectors verified', kinds)
