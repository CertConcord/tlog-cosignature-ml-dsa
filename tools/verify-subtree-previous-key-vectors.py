#!/usr/bin/env python3
"""Independently check vectors/subtree-previous-key.json.

Rebuilds each request, selects the key by the one signature line, verifies every line and
signature and derives the status, the signer calls, the signed input and the response
without the Node reference. The result is compared with the stored one afterwards. Red
controls change one rule each and must change the listed cases.
"""

import hashlib
import importlib.util
import json
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
vector = json.loads((root / 'vectors/subtree-previous-key.json').read_bytes())
sources = {}
for path, digest in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, path
    sources[path] = json.loads(data)
collect, collision, logs = sources.values()
follow.vector = collect
checkpoints, lines = collect['checkpoints'], {**collect['lines'], **vector['lines']}
signatures = {**collect['signatures'], **vector['signatures']}
encode = lambda data: shared.base64.b64encode(data).decode()
sha = lambda data: hashlib.sha256(data).hexdigest()
decode = lambda text: shared.strict_base64(text.split(' ')[2].rstrip('\n'))
stamp = lambda payload: int.from_bytes(payload[:8], 'big')
PREFIX = {'30820532300b06096086480165030403110382052100': 'ml-dsa-44', shared.SPKI87.hex(): 'ml-dsa-87', '302a300506032b6570032100': 'ed25519'}


def witness_key(name, spki):
    """(name, key ID, algorithm, raw key) of a witness."""
    prefix, algorithm = next(item for item in PREFIX.items() if spki.startswith(item[0]))
    raw = bytes.fromhex(spki[len(prefix):])
    label = {'ml-dsa-87': b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + bytes.fromhex(spki),
             'ml-dsa-44': name.encode() + b'\n\x06' + raw, 'ed25519': name.encode() + b'\n\x04' + raw}[algorithm]
    return name, hashlib.sha256(label).digest()[:4], algorithm, raw


keys = {name: (key['name'], key['spkiHex']) for name, key in {**collect['keys'], **vector['keys']}.items() if key['role'] == 'witness'}
keys.update({'hint-first': ('witness.example', collision['firstSpkiHex']), 'hint-second': ('witness.example', collision['secondSpkiHex']),
             'ed25519': ('witness.example/w1', logs['keys']['ed25519'])})
first, second = (witness_key(*keys[name]) for name in ('hint-first', 'hint-second'))
assert first[1] == second[1] and first[3] != second[3]


def message(name, origin, start, end, node, time):
    octets = lambda text: bytes([len(text.encode())]) + text.encode()
    return (b'subtree/v1\n\0' + octets(name) + time.to_bytes(8, 'big') + octets(origin)
            + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + node)


def verifies(key, origin, start, end, node, time, signature):
    if len(signature) != shared.SIG[key[2]]:
        return False
    try:
        shared.LIB[key[2]].verify(key[3], message(key[0], origin, start, end, node, time), signature)
        return True
    except Exception:
        return False


# The new material: one line and one subtree signature of the new ML-DSA-87 key. All other
# lines are made from stored ones, and there is no new ML-DSA-44 signature.
assert [name for name, line in vector['lines'].items() if 'key' in line] == ['one-witness44-new']
for name, line in vector['lines'].items():
    if 'key' in line:
        target, payload, key = checkpoints[line['checkpoint']], decode(line['text']), witness_key(*keys[line['key']])
        assert key[2] == 'ml-dsa-87' and payload[:4] == key[1] and stamp(payload[4:]) == int(line['timestamp'])
        assert verifies(key, target['origin'], 0, int(target['size']), bytes.fromhex(target['rootHex']), stamp(payload[4:]), payload[12:])
    elif 'damagedFrom' in line:
        was, now = decode(lines[line['damagedFrom']]['text']), decode(line['text'])
        assert was[:-1] == now[:-1] and was[-1] ^ 1 == now[-1], name
    else:
        assert decode(line['text']) == decode(lines[line['idFrom']]['text'])[:4] + decode(lines[line['restFrom']]['text'])[4:], name
for name, item in vector['signatures'].items():
    target, start, end, key = checkpoints[item['checkpoint']], int(item['start']), int(item['end']), witness_key(*keys[item['key']])
    assert key[2] == 'ml-dsa-87' and verifies(key, target['origin'], start, end, follow.range_hash(target['tree'], start, end), 0, shared.strict_base64(item['base64'])), name


def proof_ranges(lo, hi, start, end, known=True):
    """The ranges of an MTC subtree consistency proof, in proof order."""
    if (lo, hi) == (start, end):
        return [] if known else [(lo, hi)]
    middle = lo + follow.largest_split(hi - lo)
    if end <= middle:
        return [*proof_ranges(lo, middle, start, end, known), (middle, hi)]
    if start >= middle:
        return [*proof_ranges(middle, hi, start, end, known), (lo, middle)]
    return [*proof_ranges(middle, hi, middle, end, False), (lo, middle)]


def request(case, line):
    target, start, end = checkpoints[case['checkpoint']], int(case['start']), int(case['end'])
    tree, size = target['tree'], int(target['size'])
    node, proof = follow.range_hash(tree, start, end), [follow.range_hash(tree, *part) for part in proof_ranges(0, size, start, end)]
    if case.get('change') == 'proof':
        proof[0] = bytes([proof[0][0] ^ 1]) + proof[0][1:]
    body = f"{target['origin']}\n{size}\n{encode(bytes.fromhex(target['rootHex']))}\n" + (target['extension'] + '\n' if 'extension' in target else '')
    text = f'subtree {start} {end}\n' + ''.join(encode(item) + '\n' for item in [node, *proof]) + '\n' + body + '\n' + lines[line]['text']
    if case.get('change') == 'second-line':
        text += lines['n13-w2']['text']
    return (text.replace('subtree', 'tree', 1) if case.get('change') == 'keyword' else text), node


def previous_of(case, current, any_key):
    """The key and the signer of the setting, None without it, or a refusal."""
    if 'previous' not in case:
        return None
    if case['previous'] is None or case.get('form'):
        raise shared.Refused('SUBTREE_POLICY')
    key = witness_key(current[0], keys[case['previous']][1])
    if not any_key and (key[2] == 'ed25519' or key[1] == current[1] or key[3] == current[3]):
        raise shared.Refused('SUBTREE_POLICY')
    return key, case['previousSign']


def derive(case, line=None, only_new=False, new_signs_all=False, unverified_line=False, unverified_answer=False, any_key=False, setting_last=False):
    calls, extra = [0, 0], {}
    done = lambda code: {'expected': code, 'calls': calls, **extra}
    try:
        text, node = request(case, line or case['line'])
        target, start, end = checkpoints[case['checkpoint']], int(case['start']), int(case['end'])
        malformed = case.get('change') in ('keyword', 'second-line')
        if setting_last and malformed:
            return done('HTTP_400')
        current = witness_key(*keys[case['key']])
        previous = previous_of(case, current, any_key)
        if malformed or 'extension' in target:
            return done('HTTP_400')
        name, payload = text.split('\u2014 ')[1].split(' ')[0], decode('\u2014 ' + text.split('\u2014 ')[1])
        index, key, signer = 0, current, case['sign']
        if previous and payload[:4] == previous[0][1] and not only_new:
            index, key, signer = 1, *previous
        now, skew = case.get('at', collect['at']), case.get('maxFutureSkew', collect['maxFutureSkew'])
        time, origin = stamp(payload[4:]), target['origin']
        good = verifies(key, origin, 0, int(target['size']), bytes.fromhex(target['rootHex']), time, payload[12:])
        if name != key[0] or payload[:4] != key[1] or not 0 < time <= now + skew or not (good or unverified_line):
            return done('HTTP_403')
        if case.get('change') == 'proof':
            return done('HTTP_422')
        if case.get('unknownOrigin'):
            return done('HTTP_404')
        if new_signs_all:
            index, key, signer = 0, current, case['sign']
        calls[index] += 1
        extra['signedInputSha256'] = sha(message(key[0], origin, start, end, node, 0))
        if signer == 'throws':
            return done('SIGNER_STOPPED')
        answer = shared.strict_base64(signatures[signer]['base64'])
        if len(answer) != shared.SIG[key[2]]:
            return done('SUBTREE_SIGNATURE_LENGTH')
        if not unverified_answer and not verifies(key, origin, start, end, node, 0, answer):
            return done('SUBTREE_SIGNER_SIGNATURE')
        extra['responseSha256'] = sha((encode(answer) + '\n').encode())
        return done('HTTP_200')
    except shared.Refused as error:
        return done(str(error))


FIELDS = ('expected', 'calls', 'signedInputSha256', 'responseSha256')
without = lambda case: {name: value for name, value in case.items() if name not in ('previous', 'previousSign', 'form')}
for case in vector['cases']:
    assert sha(request(case, case['line'])[0].encode()) == case['requestSha256'], case['id']
    outcome = derive(case)
    assert outcome == {name: case[name] for name in FIELDS if name in case}, (case['id'], outcome)
    assert derive(without(case))['expected'] == case['withoutSetting'], case['id']

for case in vector['collectCases']:
    listed = [(words[1], words[2].strip('<>')) for words in map(str.split, case['policy']) if words[0] == 'witness']
    records, statuses, calls, signed, eligible = [], [], [0, 0], [], []
    legacy = count_for(case)
    for name, key in listed:
        # Each key of the policy gets a request with its own line.
        line = next(item for item in case['lines'] if decode(lines[item]['text'])[:4] == witness_key(*keys[key])[1])
        outcome = derive(case, line)
        statuses.append(int(outcome['expected'][5:]))
        calls = [a + b for a, b in zip(calls, outcome['calls'])]
        records.append(f"{name} {'SIGNED' if statuses[-1] == 200 else 'SUBTREE_HTTP_STATUS'}")
        if statuses[-1] == 200:
            answer = next(shared.strict_base64(item['base64']) for item in signatures.values()
                          if sha((item['base64'] + '\n').encode()) == outcome['responseSha256'])
            signed.append(sha(answer))
            if legacy or witness_key(*keys[key])[2] == 'ml-dsa-87':
                eligible.append(name)
    # The quorum of each policy is any one of its witnesses.
    assert (case['policy'][-1], len(listed)) in {('quorum old', 1), ('quorum new', 1), ('quorum g', 2)}
    assert [case[field] for field in ('statuses', 'calls', 'quorumMet', 'witnesses', 'signatures')] == [sorted(statuses), calls, bool(eligible), records, signed], case['id']
    assert case['expected'] == ('QUORUM' if eligible else 'NO_QUORUM'), case['id']


def changed(**rule):
    return {case['id'][len('subtree-previous-key-'):] for case in vector['cases'] if derive(case, **rule) != derive(case)}


accepted = {'mldsa87-old-line', 'mldsa44-old-line', 'mldsa44-old-line-at-the-time-limit'}
faults = {'mldsa87-old-signer-gives-a-signature-of-the-new-key', 'mldsa44-old-signer-gives-a-signature-of-the-new-key', 'old-signer-signs-another-range', 'old-signer-throws'}
assert changed(only_new=True) == accepted | faults | {'old-line-and-a-wrong-proof', 'old-line-and-an-unknown-origin'}
assert changed(new_signs_all=True) == accepted | faults
assert changed(unverified_line=True) == {'mldsa87-old-id-with-a-signature-of-the-new-key', 'mldsa87-new-id-with-a-signature-of-the-old-key',
                                         'mldsa87-old-line-damaged', 'mldsa44-old-line-damaged',
                                         'mldsa44-old-id-with-a-signature-of-the-new-key', 'mldsa44-new-id-with-a-signature-of-the-old-key'}
assert changed(unverified_answer=True) == {'mldsa87-old-signer-gives-a-signature-of-the-new-key', 'mldsa87-new-signer-gives-a-signature-of-the-old-key', 'old-signer-signs-another-range'}
assert changed(any_key=True) == {'same-key-twice', 'same-key-id', 'ed25519-previous-key'}
assert changed(setting_last=True) == {'wrong-setting-and-a-malformed-request'}
print('subtree-previous-key vectors verified', len(vector['cases']), len(vector['collectCases']))
