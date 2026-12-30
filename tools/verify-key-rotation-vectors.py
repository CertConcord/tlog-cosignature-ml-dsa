#!/usr/bin/env python3
"""Independently check vectors/key-rotation.json.

Derives the outcome of each step in which a log or a witness changes its key, without
the Node reference, and compares it with the stored one afterwards. Policies and the
signature checks use tools/tlog_policy_verify.py. Red controls change one rule each
and must change stored outcomes.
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
sha = lambda data: hashlib.sha256(data).digest()
b64 = lambda data: base64.b64encode(data).decode()
vector = json.loads((root / 'vectors/key-rotation.json').read_bytes())
at, skew = vector['at'], vector['maxFutureSkew']
(source_path, source_digest), = vector['sourceVectors'].items()
source_bytes = (root / source_path).read_bytes()
assert sha(source_bytes).hex() == source_digest
source = json.loads(source_bytes)
assert all(vector['lines'][line]['text'] == source['lines'][stored] for line, stored in vector['sourceLines'].items())

checkpoints = {name: (c['origin'], c['size'], bytes.fromhex(c['rootHex'])) for name, c in vector['checkpoints'].items()}
leaf = {name: sha(b'\0' + text.encode()) for name, text in vector['records'].items()}
node = lambda left, right: sha(b'\1' + left + right)
assert [checkpoints[c][1:] for c in ('first', 'next', 'other-first', 'other-next')] == [
    (1, leaf['a']), (2, node(leaf['a'], leaf['b'])), (1, leaf['x']), (2, node(leaf['x'], leaf['b']))]
assert checkpoints['one'] == (source['origin'], source['size'], bytes.fromhex(source['rootHex']))

SPKI = {'ed25519': '302a300506032b6570032100', 'ml-dsa-44': '30820532300b06096086480165030403110382052100', 'ml-dsa-87': '30820a32300b060960864801650304031303820a2100'}
TYPE = {'ed25519': b'\x01', 'ml-dsa-44': b'\x06', 'ml-dsa-87': shared.PRIVATE}
keys, verifier_keys = {}, {}
for key_id, key in vector['keys'].items():
    spki, prefix, name = bytes.fromhex(key['spkiHex']), bytes.fromhex(SPKI[key['algorithm']]), key['name'].encode()
    raw = spki[len(prefix):]
    assert spki.startswith(prefix) and len(raw) == shared.RAW[key['algorithm']]
    material = TYPE[key['algorithm']] + raw
    if key['role'] == 'witness' and key['algorithm'] == 'ml-dsa-87':
        identifier = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki)[:4]
    else:
        identifier = sha(name + b'\n' + material)[:4]
    verifier_keys[key_id] = name + b'+' + identifier.hex().encode() + b'+' + base64.b64encode(material)
    keys[key_id] = shared.verifier_key(verifier_keys[key_id], key['role'])
assert keys['witness-old'][0] == keys['witness-new'][0] and keys['log-old'][0] == keys['log-new'][0]


def split(text):
    dash, name, encoded = text[:-1].split(' ')
    data = shared.strict_base64(encoded)
    assert dash == '\u2014' and text.endswith('\n')
    return name, data[:4], data[4:]


def valid(key, checkpoint, payload):
    origin, size, tree = checkpoints[checkpoint]
    if key[2] == 'ed25519':
        return len(payload) == 64 and shared.ed25519.verify(key[3], f'{origin}\n{size}\n{b64(tree)}\n'.encode(), payload)
    return 0 < int.from_bytes(payload[:8], 'big') <= at + skew and shared.ml_dsa_verifies(key, origin, size, tree, payload)


for line_id, line in vector['lines'].items():
    name, identifier, payload = split(line['text'])
    assert (name, identifier) == keys[line['key']][:2] and valid(keys[line['key']], line['checkpoint'], payload), line_id


def verified(case, texts, admitted):
    """The lines of admitted keys, in the order of the admitted keys. Each must verify."""
    found = []
    for key_id in admitted:
        for text in texts:
            name, identifier, payload = split(text)
            if (name, identifier) == keys[key_id][:2]:
                assert valid(keys[key_id], case['checkpoint'], payload), case['id']
                found.append(text)
    return found


def monitor(case, texts, logs, witness):
    if not verified(case, texts, logs):
        return 'MONITOR_LOG_SIGNATURE'
    return 'VALID' if len(verified(case, texts, [witness])) == 1 else 'MONITOR_WITNESS_SIGNATURE'


def consistent(old, old_root, size, tree, proof):
    if old == size:
        return not proof and old_root == tree
    if old == 0:
        return not proof
    assert (old, size) == (1, 2)
    return len(proof) == 1 and node(old_root, proof[0]) == tree


MONITORS = {'old': ['log-old'], 'both': ['log-old', 'log-new'], 'new': ['log-new']}


def derive(case, keep_unverified=False, need_every_key=False, one_vote_per_name=False, any_adds_votes=False, empty_state=False):
    origin, size, tree = checkpoints[case['checkpoint']]
    body = f'{origin}\n{size}\n{b64(tree)}\n\n'
    texts = [vector['lines'][line]['text'] for line in case['lines']]
    note = body + ''.join(texts)
    result = {'noteSha256': sha(note.encode()).hex()}
    if case['entry'] == 'getMonitorCheckpoint':
        return {**result, 'expected': monitor(case, texts, case['admittedLogs'], case['witness'])}

    if case['entry'] == 'processAddCheckpoint':
        state = None if empty_state else case['state']
        stored = (0, sha(b''), 0) if state is None else (*checkpoints[state['checkpoint']][1:], state['timestamp'])
        kept = verified(case, texts, case['admittedLogs'])
        if not kept or need_every_key and len(kept) != len(case['admittedLogs']):
            return {**result, 'expected': 'HTTP_403', 'signerCalls': 0}
        if case['old'] != stored[0]:
            return {**result, 'expected': 'HTTP_409', 'signerCalls': 0, 'body': f'{stored[0]}\n'}
        if not consistent(case['old'], stored[1], size, tree, [bytes.fromhex(item) for item in case['proof']]):
            return {**result, 'expected': 'HTTP_422', 'signerCalls': 0}
        if at < stored[2]:
            return {**result, 'expected': 'ADD_CHECKPOINT_CLOCK', 'signerCalls': 0}
        reply = vector['lines'][case['reply']]
        if empty_state and reply['checkpoint'] != case['checkpoint']:
            return {**result, 'expected': 'HTTP_200'}
        assert (reply['key'], reply['checkpoint'], int.from_bytes(split(reply['text'])[2][:8], 'big')) == (case['witness'], case['checkpoint'], at)
        kept = (texts if keep_unverified else kept) + [reply['text']]
        result.update(expected='HTTP_200', signerCalls=1, monitorNoteSha256=sha((body + ''.join(kept)).encode()).hex(),
                      previous={'size': stored[0], 'rootHex': stored[1].hex(), 'timestamp': stored[2]})
        if case['checkpoint'] == 'one':
            result['monitors'] = {name: monitor(case, kept, logs, case['witness']) for name, logs in MONITORS.items()}
        return result

    lines = case['policy']
    for key_id, text in verifier_keys.items():
        lines = [line.replace(f'<{key_id}>', text.decode()) for line in lines]
    legacy = count_for(case)
    policy = shared.parse_policy(('\n'.join(lines) + '\n').encode(), count_ml_dsa_44=legacy)
    try:
        code, counted, rejected, logs = shared.check_note(note, policy, {'at': at, 'maxFutureSkew': skew})
    except shared.Refused as error:
        return {**result, 'expected': str(error)}
    assert not rejected
    names = {item['name'].encode() for item in counted}
    if one_vote_per_name:
        names = {item['name'].encode() for item in {item['keyName']: item for item in counted}.values()}
        code = 'VALID' if shared.witnessed(policy[3], policy[2], names) else 'TLOG_POLICY_QUORUM_NOT_MET'
    if any_adds_votes and policy[3] in policy[2]:
        votes = lambda name: sum(map(votes, policy[2][name][1])) if name in policy[2] else name in names
        code = 'VALID' if votes(policy[3]) >= policy[2][policy[3]][0] else 'TLOG_POLICY_QUORUM_NOT_MET'
    result.update(expected=code, counted=[item['name'] for item in counted])
    return {**result, 'logs': [item['algorithm'] for item in logs]} if code == 'VALID' else result


FIELDS = ('noteSha256', 'expected', 'signerCalls', 'body', 'monitorNoteSha256', 'previous', 'monitors', 'logs', 'counted')
stored_result = lambda case: {field: case[field] for field in FIELDS if field in case}
assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 31
for case in vector['cases']:
    outcome = derive(case)
    assert outcome == stored_result(case), (case['id'], outcome)

prefix = 'key-rotation-'
changed = lambda **rule: {case['id'][len(prefix):] for case in vector['cases'] if derive(case, **rule) != stored_result(case)}
controls = {
    'monitor checkpoint keeps every log line': (changed(keep_unverified=True), {'log-signs-both-witness-admits-old', 'log-signs-both-witness-admits-new'}),
    'every admitted log key must sign': (changed(need_every_key=True), {'log-signs-old-witness-admits-both', 'log-signs-new-witness-admits-both'}),
    'one vote per key name': (changed(one_vote_per_name=True), {'witness-flat-group-two-keys-of-one-witness'}),
    'an any group adds its votes': (changed(any_adds_votes=True), {'witness-any-group-two-keys-of-one-witness'}),
    'the new key starts with empty state': (changed(empty_state=True), {case['id'][len(prefix):] for case in vector['cases'] if case.get('state')}),
}
for control, (actual, expected) in controls.items():
    assert actual == expected, (control, sorted(actual))
print('key rotation vectors verified: 31 cases;', '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
