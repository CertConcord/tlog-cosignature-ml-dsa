#!/usr/bin/env python3
"""Independently check vectors/role-identifiers.json.

An ML-DSA-87 log line carries the C2SP signed-note key ID over the raw public key.
A witness line carries the experimental key hint over the DER SPKI. This script takes
the raw key from the SPKI, derives both identifiers, verifies the signatures and
derives each outcome before it reads the stored one. It does not use the Node
reference. Red controls change one rule each and must change stored outcomes.
"""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).digest()
b64 = lambda data: base64.b64encode(data).decode()
vector = json.loads((root / 'vectors/role-identifiers.json').read_bytes())
SPKI87 = bytes.fromhex('30820a32300b060960864801650304031303820a2100')
IDENTIFIER = b'certconcord/tlog-ml-dsa-87/v1'
at, skew = vector['at'], vector['maxFutureSkew']
node = sha(b'\0' + vector['recordAscii'].encode())
assert node.hex() == vector['rootHex'] and vector['size'] == 1

parties = {}
for party, stored in vector['parties'].items():
    spki, name = bytes.fromhex(stored['spkiHex']), stored['name'].encode()
    raw = spki[len(SPKI87):]
    assert spki.startswith(SPKI87) and len(raw) == 2592
    ids = {'key-id': sha(name + b'\n' + b'\xff' + IDENTIFIER + raw)[:4], 'hint': sha(IDENTIFIER + b'\n' + name + b'\n' + spki)[:4]}
    assert (ids['key-id'].hex(), ids['hint'].hex()) == (stored['keyIDHex'], stored['keyHintHex']) and ids['key-id'] != ids['hint']
    parties[party] = {'name': name, 'raw': raw, **ids}


def verifies(party, origin, timestamp, signature):
    message = (b'subtree/v1\n\0' + bytes([len(party['name'])]) + party['name'] + timestamp.to_bytes(8, 'big')
               + bytes([len(origin)]) + origin + bytes(8) + (1).to_bytes(8, 'big') + node)
    try:
        ml_dsa_87.verify(party['raw'], message, signature)
        return len(signature) == 4627
    except Exception:
        return False


signatures = {}
for signature_id, stored in vector['signatures'].items():
    signature = base64.b64decode(stored['base64'], validate=True)
    assert verifies(parties[stored['signer']], parties[stored['log']]['name'], stored['timestamp'], signature), signature_id
    signatures[signature_id] = (stored['signer'], stored['timestamp'], signature)


def line(text):
    signature_id, kind = text.split('/')
    signer, timestamp, signature = signatures[signature_id]
    party = parties[signer]
    return f"\u2014 {party['name'].decode()} {b64(party[kind] + timestamp.to_bytes(8, 'big') + signature)}\n"


def matching(case, admitted, accepted):
    """The lines of one admitted key under the accepted identifiers. Each must verify."""
    origin, party = parties[case['log']]['name'], parties[admitted]
    found = []
    for text in case['lines']:
        name, payload = line(text)[2:-1].split(' ')
        payload = base64.b64decode(payload)
        if name.encode() != party['name'] or payload[:4] not in [party[kind] for kind in accepted]:
            continue
        timestamp = int.from_bytes(payload[4:12], 'big')
        assert 0 < timestamp <= at + skew and verifies(party, origin, timestamp, payload[12:]), case['id']
        found.append(line(text))
    return found


LOG_REFUSED = {'processAddCheckpoint': 'HTTP_403', 'getMonitorCheckpoint': 'MONITOR_LOG_SIGNATURE',
               'verifyCheckpointPolicy': 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED', 'verifyTlogProof': 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED',
               'assertCheckpointLogSignature': 'CHECKPOINT_LOG_SIGNATURE_REQUIRED'}
WITNESS_REFUSED = {'verifySubtreeCheckpoint': 'SUBTREE_WITNESS_KEY', 'verifySubtreeRequest': 'SUBTREE_WITNESS_KEY',
                   'verifySubtreeResponse': 'SUBTREE_WITNESS_KEY', 'postSignSubtree': 'SUBTREE_WITNESS_KEY',
                   'processSignSubtree': 'HTTP_403', 'processSignSubtreeBytes': 'HTTP_403', 'postAddCheckpoint': 'ADD_CHECKPOINT_RESPONSE',
                   'getMonitorCheckpoint': 'MONITOR_WITNESS_SIGNATURE', 'verifyCheckpointPolicy': 'TLOG_POLICY_QUORUM_NOT_MET',
                   'verifyTlogProof': 'TLOG_POLICY_QUORUM_NOT_MET'}
POLICY = ('verifyCheckpointPolicy', 'verifyTlogProof')


def derive(case, log_ids=('key-id',), witness_ids=('hint',), once=True):
    entry = case['entry']
    if entry == 'selectMlDsa87Key':
        party = parties[case['admittedWitness']]
        return {'expected': 'VALID' if party[case['identifier']] in [party[kind] for kind in witness_ids] else 'NOTE_KEY_UNKNOWN'}
    origin = parties[case['log']]['name']
    body = f"{origin.decode()}\n1\n{b64(node)}\n"
    result = {'noteSha256': sha((body + '\n' + ''.join(map(line, case['lines']))).encode()).hex()}
    signs, sends = entry.startswith('process'), entry in ('postSignSubtree', 'postAddCheckpoint', 'getMonitorCheckpoint')
    logs, code = [], None
    if entry in LOG_REFUSED and 'admittedLogs' in case:
        for admitted in case['admittedLogs']:
            lines = matching(case, admitted, log_ids)
            # A policy counts only a log whose key name is the origin.
            if entry in POLICY and parties[admitted]['name'] != origin:
                lines = []
            logs += [(admitted, text) for text in (lines[:1] if once else lines)]
        code = None if logs else LOG_REFUSED[entry]
    witnesses = []
    if code is None and entry in WITNESS_REFUSED and 'admittedWitness' in case:
        lines = matching(case, case['admittedWitness'], witness_ids)
        witnesses = [(case['admittedWitness'], text) for text in (lines[:1] if once else lines)]
        code = None if witnesses else WITNESS_REFUSED[entry]
    result['expected'] = code or ('HTTP_200' if signs else 'VALID')
    if signs:
        result['signerCalls'] = 0 if code else 1
    if sends:
        # The subtree client checks the reference checkpoint before it sends.
        result['requests'] = 0 if code and entry == 'postSignSubtree' else 1
    if entry == 'processAddCheckpoint' and not code:
        reply_signer, reply_time, _ = signatures[case['reply']]
        assert (reply_signer, reply_time) == (case['admittedWitness'], at)
        note = body + '\n' + ''.join(text for _, text in logs) + line(case['reply'] + '/hint')
        result['monitorNoteSha256'] = sha(note.encode()).hex()
    if entry in POLICY and not code:
        result['counted'] = {'logs': [parties[p]['name'].decode() for p, _ in logs], 'witnesses': [parties[p]['name'].decode() for p, _ in witnesses]}
    return result


FIELDS = ('noteSha256', 'expected', 'signerCalls', 'requests', 'monitorNoteSha256', 'counted')
stored = lambda case: {field: case[field] for field in FIELDS if field in case}
assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 35
for case in vector['cases']:
    outcome = derive(case)
    assert outcome == stored(case), (case['id'], outcome)

both = ('key-id', 'hint')
changed = lambda **rule: {case['id'] for case in vector['cases'] if derive(case, **rule) != stored(case)}
log_accepts_hint, witness_accepts_key_id = changed(log_ids=both), changed(witness_ids=both)
assert {case['id'] for case in vector['cases'] if case.get('identifier') == 'hint' and case['role'] == 'log'} <= log_accepts_hint
assert {case['id'] for case in vector['cases'] if case.get('identifier') == 'key-id' and case['role'] == 'witness'} <= witness_accepts_key_id
twice = changed(log_ids=both, witness_ids=both, once=False)
assert {'role-id-log-both-identifiers-counted-once', 'role-id-witness-both-identifiers-counted-once'} <= twice
print(f'role identifier vectors verified: 35 cases; log accepts hint: {len(log_accepts_hint)} changed, '
      f'witness accepts key ID: {len(witness_accepts_key_id)} changed, both counted: {len(twice)} changed')
