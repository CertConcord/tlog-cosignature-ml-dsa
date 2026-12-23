#!/usr/bin/env python3
"""Independently check vectors/witness-key-overlap.json.

Rebuilds each add-checkpoint request, response and monitor checkpoint from the stored
signatures, without the Node reference, and derives each outcome before it is compared
with the stored one. Signature checks use tools/tlog_policy_verify.py. Red controls
change one rule each and must change stored outcomes.
"""

import base64
import functools
import hashlib
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
sha = lambda data: hashlib.sha256(data).digest()
digest = lambda text: sha(text.encode()).hex()
b64 = lambda data: base64.b64encode(data).decode()
vector = json.loads((root / 'vectors/witness-key-overlap.json').read_bytes())
at = vector['at']
sources = {}
for path, expected in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert sha(data).hex() == expected, path
    sources[Path(path).stem] = json.loads(data)
rotation, policy, many, large, collision = (sources[name] for name in (
    'key-rotation', 'tlog-policy', 'monitor-65-signatures', 'combined-capacity', 'key-hint-collision'))

SPKI = {'ed25519': '302a300506032b6570032100', 'ml-dsa-44': '30820532300b06096086480165030403110382052100', 'ml-dsa-87': '30820a32300b060960864801650304031303820a2100'}
TYPE = {'ed25519': b'\x01', 'ml-dsa-44': b'\x06', 'ml-dsa-87': shared.PRIVATE}


def public_key(spki_hex):
    spki = bytes.fromhex(spki_hex)
    (algorithm, prefix), = [(name, bytes.fromhex(text)) for name, text in SPKI.items() if spki.startswith(bytes.fromhex(text))]
    raw = spki[len(prefix):]
    assert len(raw) == shared.RAW[algorithm]
    return algorithm, raw


def key_id(name, key, role):
    algorithm, raw = key
    if role == 'witness' and algorithm == 'ml-dsa-87':
        return sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + bytes.fromhex(SPKI[algorithm]) + raw)[:4]
    return sha(name.encode() + b'\n' + TYPE[algorithm] + raw)[:4]


keys = {name: public_key(value) for name, value in {
    **vector['keys'], 'old-44': rotation['keys']['witness-old']['spkiHex'], 'log-ed': rotation['keys']['log-old']['spkiHex'],
    'log-87': rotation['keys']['log-new']['spkiHex'], 'rotation-log': rotation['keys']['rotation-log']['spkiHex'],
    'collision-first': collision['firstSpkiHex'], 'collision-second': collision['secondSpkiHex']}.items()}
log44 = base64.b64decode(policy['vkeys']['log-44'].split('+', 2)[2])
assert log44[:1] == b'\x06'
keys['log-44'] = ('ml-dsa-44', log44[1:])
many_keys = [public_key(value) for value in many['logSpkiHex']]


def split(text):
    dash, name, encoded = text[:-1].split(' ')
    data = shared.strict_base64(encoded)
    assert dash == '\u2014' and text.endswith('\n')
    return name, data[:4], data[4:]


def note(origin, size, tree, lines, body=None):
    return {'origin': origin, 'size': size, 'root': tree, 'body': body or f'{origin}\n{size}\n{b64(tree)}\n', 'lines': lines}


def rotated(name, lines):
    item = rotation['checkpoints'][name]
    return note(item['origin'], item['size'], bytes.fromhex(item['rootHex']), [rotation['lines'][line]['text'] for line in lines])


many_body, many_lines = bytes.fromhex(many['request64Utf8Hex']).decode().removeprefix('old 0\n\n').split('\n\n')
large_lines = [f"\u2014 {large['origin']} {b64(key_id(large['origin'], key, 'log') + bytes.fromhex(value))}\n"
               for key, value in zip(many_keys, large['logSignatureHex'], strict=True)]
checkpoints = {
    'one': rotated('one', ['log-old', 'log-new']), 'next': rotated('next', ['log-next']), 'other-next': rotated('other-next', ['log-other-next']),
    'many': note(many['origin'], many['size'], bytes.fromhex(many['rootHex']), many_lines.splitlines(True)),
    'large': note(large['origin'], large['size'], bytes.fromhex(large['rootHex']), large_lines,
                  large['baseBodyAscii'] + large['extensionAscii'] * large['extensionBytes'] + '\n'),
}
assert checkpoints['many']['body'] == many_body + '\n' and len(checkpoints['many']['lines']) == len(large_lines) == 64
MONITOR_BYTES = 1048576 - 7 + 6449
assert MONITOR_BYTES == large['monitor']['bytes']


@functools.cache
def cosigned(checkpoint, name, key, payload):
    """Whether payload is a timestamp and a cosignature of the checkpoint."""
    item = checkpoints[checkpoint]
    return shared.ml_dsa_verifies((name, None, *key), item['origin'], item['size'], item['root'], payload)


@functools.cache
def log_line_verifies(checkpoint, key, payload):
    item = checkpoints[checkpoint]
    if key[0] == 'ed25519':
        return len(payload) == 64 and shared.ed25519.verify(key[1], item['body'].encode(), payload)
    return 0 < int.from_bytes(payload[:8], 'big') <= at + vector['maxFutureSkew'] and cosigned(checkpoint, item['origin'], key, payload)


def signature(label):
    if label == 'old-44':
        return split(rotation['lines']['witness-old']['text'])[2][8:]
    return base64.b64decode(vector['signatures'][label]['base64'], validate=True)


for label, item in vector['signatures'].items():
    assert keys[item['key']][0] == 'ml-dsa-87'
    assert cosigned(item['checkpoint'], item['name'], keys[item['key']], item['timestamp'].to_bytes(8, 'big') + signature(label)), label
assert int.from_bytes(split(rotation['lines']['witness-old']['text'])[2][:8], 'big') == at


def consistent(old, old_root, item, proof):
    if old == 0:
        return not proof
    assert (old, item['size']) == (1, 2)
    return len(proof) == 1 and sha(b'\1' + old_root + proof[0]) == item['root']


def derive(case, one_line=False, no_limit=False, limit_first=False, any_time=False, log_key_allowed=False, equal_id_allowed=False):
    item, name, new = checkpoints[case['checkpoint']], case['name'], keys[case['key']]
    hashes = ''.join(b64(bytes.fromhex(value)) + '\n' for value in case.get('proof', []))
    lines = item['lines'] if case.get('lines', True) else []
    request = f"{'new' if case.get('malformed') else 'old'} {case.get('old', 0)}\n{hashes}\n{item['body']}\n{''.join(lines)}"
    result = {'requestSha256': digest(request)}
    stop = lambda code, **more: {**result, 'expected': code, 'signerCalls': [0, 0], **more}

    previous = None
    if 'previous' in case:
        if case['previous'] is None or case['previousSign'] is None:
            return stop('ADD_CHECKPOINT_POLICY')
        previous = keys[case['previous']]
        same_id = previous[0] != 'ed25519' and key_id(name, previous, 'witness') == key_id(name, new, 'witness')
        if previous[0] == 'ed25519' or previous == new or same_id and not equal_id_allowed:
            return stop('ADD_CHECKPOINT_POLICY')
    if case.get('malformed') or not lines:
        return stop('HTTP_400')
    if case.get('unknownOrigin'):
        return stop('HTTP_404')
    logs = many_keys[:case['logs']] if isinstance(case['logs'], int) else [keys[log] for log in case['logs']]
    if new in logs or previous in logs and not log_key_allowed:
        return stop('ADD_CHECKPOINT_POLICY')
    kept = []
    for log in logs:
        for line in lines:
            line_name, identifier, payload = split(line)
            if (line_name, identifier) == (item['origin'], key_id(item['origin'], log, 'log')):
                assert log_line_verifies(case['checkpoint'], log, payload), case['id']
                kept.append(line)
    if not kept:
        return stop('HTTP_403')
    kept.sort(key=lines.index)
    old, state = case.get('old', 0), case.get('state') or {'size': 0, 'rootHex': '', 'timestamp': 0}

    retained = f"{item['body']}\n{''.join(kept)}"
    length = lambda key: len(f'\u2014 {name} \n'.encode()) + len(b64(bytes(12 + shared.SIG[key[0]])))
    over = previous is not None and not no_limit and (
        len(kept) + 2 > 65 or len(retained.encode()) + length(new) + length(previous) > MONITOR_BYTES)
    if limit_first and over:
        return stop('HTTP_400')
    if old > item['size']:
        return stop('HTTP_400')
    if old != state['size']:
        return stop('HTTP_409', body=f"{state['size']}\n")
    if not consistent(old, bytes.fromhex(state['rootHex']), item, [bytes.fromhex(value) for value in case.get('proof', [])]):
        return stop('HTTP_422')
    if at < state['timestamp']:
        return stop('ADD_CHECKPOINT_CLOCK')
    if over:
        return stop('HTTP_400')

    signers = [(case['key'], case['sign'])] + ([(case['previous'], case['previousSign'])] if previous and not one_line else [])
    calls, reply = [0, 0], []
    for index, (key, label) in enumerate(signers):
        calls[index] = 1
        stamp = vector['signatures'].get(label, {'timestamp': at})['timestamp'] if any_time else at
        payload = stamp.to_bytes(8, 'big') + signature(label)
        if not cosigned(case['checkpoint'], name, keys[key], payload):
            return {**result, 'expected': 'ADD_CHECKPOINT_SIGNER_SIGNATURE', 'signerCalls': calls}
        reply.append(f"\u2014 {name} {b64(key_id(name, keys[key], 'witness') + payload)}\n")
    monitor = retained + ''.join(reply)
    result.update(expected='HTTP_200', signerCalls=calls, responseSha256=digest(''.join(reply)), responseLines=len(reply),
                  monitorSha256=digest(monitor), monitorBytes=len(monitor.encode()),
                  record={'previousSize': old, 'size': item['size'], 'rootHex': item['root'].hex(), 'timestamp': at}, readers={})
    for reader in (case['key'], case.get('previous', case.get('absent'))):
        found = [line for line in reply if split(line)[1] == key_id(name, keys[reader], 'witness')]
        result['readers'][reader] = {'client': 'VALID', 'monitor': 'VALID'} if len(found) == 1 else {
            'client': 'ADD_CHECKPOINT_RESPONSE', 'monitor': 'MONITOR_WITNESS_SIGNATURE'}
    return result


FIELDS = ('requestSha256', 'expected', 'signerCalls', 'body', 'responseSha256', 'responseLines', 'monitorSha256', 'monitorBytes', 'record', 'readers')
stored_result = lambda case: {field: case[field] for field in FIELDS if field in case}
short = lambda case: case['id'].removeprefix('witness-overlap-')
assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 29
for case in vector['cases']:
    outcome = derive(case)
    assert outcome == stored_result(case), (case['id'], outcome)

changed = lambda **rule: {short(case) for case in vector['cases'] if derive(case, **rule) != stored_result(case)}
controls = {
    'only the new key signs': (changed(one_line=True), {short(case) for case in vector['cases'] if case['signerCalls'] == [1, 1]}),
    'no monitor limit': (changed(no_limit=True), {'64-log-lines', 'monitor-bytes-over-limit'}),
    'monitor limit before the recorded size': (changed(limit_first=True), {'old-size-differs-before-monitor-limit'}),
    'each line has its own time': (changed(any_time=True), {'previous-signature-with-other-time'}),
    'a log key may be the previous key': (changed(log_key_allowed=True), {'previous-key-is-mldsa87-log-key', 'previous-key-is-mldsa44-log-key'}),
    'two keys may share an identifier': (changed(equal_id_allowed=True), {'same-key-hint'}),
}
for control, (actual, expected) in controls.items():
    assert actual == expected, (control, sorted(actual), sorted(expected))
print('witness key overlap vectors verified: 29 cases;', '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
