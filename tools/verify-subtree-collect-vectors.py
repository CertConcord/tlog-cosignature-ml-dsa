#!/usr/bin/env python3
"""Independently check vectors/subtree-collect.json.

Derives each request, tile read, witness record, subtree and quorum without the Node
reference, and compares them with the stored ones afterwards. Trees and tile paths use the
functions of tools/verify-checkpoint-follow-vectors.py, policies and signatures
tools/tlog_policy_verify.py. Red controls change one rule each and must change exactly the
listed cases.
"""

import hashlib
import importlib.util
import json
import re
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
vector = json.loads((root / 'vectors/subtree-collect.json').read_bytes())
# The functions read these names of their module.
follow.vector = vector
follow.start, follow.skew = at, skew = vector['at'], vector['maxFutureSkew']
follow.checkpoints = checkpoints = vector['checkpoints']
follow.vkeys = vkeys = {name: follow.verifier_text(key) for name, key in vector['keys'].items()}
follow.texts = texts = {name: line['text'] for name, line in vector['lines'].items()}
keys = {name: shared.verifier_key(vkeys[name].encode(), key['role']) for name, key in vector['keys'].items()}
encode = lambda data: shared.base64.b64encode(data).decode()
digest = lambda data: hashlib.sha256(data).hexdigest()
stamp = lambda payload: int.from_bytes(payload[:8], 'big')

for path, expected in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert digest(data) == expected, path
    source = json.loads(data)
for name, item in checkpoints.items():
    assert item['size'] == item['tree']['size'] and follow.range_hash(item['tree'], 0, int(item['size'])).hex() == item['rootHex'], name
for name, line in vector['lines'].items():
    target, (key_name, identifier, payload) = checkpoints[line['checkpoint']], follow.split_line(line['text'])
    key = keys[line['key']]
    assert (key_name, identifier) == key[:2] and stamp(payload) == int(line['timestamp']), name
    # Time zero is not a time, but the signature itself holds.
    good = shared.ml_dsa_verifies(key, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload)
    assert good != line.get('damaged', False), name
signatures = {name: shared.strict_base64(item['base64']) for name, item in vector['signatures'].items()}
for name, item in vector['signatures'].items():
    target, start, end = checkpoints[item['checkpoint']], int(item['start']), int(item['end'])
    good = shared.ml_dsa_verifies(keys[item['key']], target['origin'], end, follow.range_hash(target['tree'], start, end), bytes(8) + signatures[name], start)
    assert good != (item.get('damaged', False) or item.get('short', False)), name
# There is no new ML-DSA-44 signature: each one is a part of the earlier vector.
stored = [bytes.fromhex(source['wires'][name]['utf8Hex']).decode() for name in ('monitor-log44-witness44', 'response-witness44')]
for text in [*(line['text'] for line in vector['lines'].values() if keys[line['key']][2] == 'ml-dsa-44'),
             *(item['base64'] for item in vector['signatures'].values() if keys[item['key']][2] == 'ml-dsa-44')]:
    assert any(text in wire for wire in stored)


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


def is_subtree(start, end):
    """Whether start is a multiple of the smallest power of two that is not below the length."""
    width = 1
    while width < end - start:
        width *= 2
    return start <= end and start % width == 0


def quorum_result(policy, names):
    return {'quorumMet': shared.quorum_met(policy, names), 'quorumNone': policy[3] == b'none'}


def answer(reply, key, origin, start, end, node, drop_time):
    """The record of one response and the signature, if it verifies."""
    if reply.get('silent'):
        return {'result': 'WITNESS_ABORTED'}, None
    if reply.get('close'):
        return {'result': 'WITNESS_NETWORK'}, None
    if 'status' in reply:
        return {'result': 'SUBTREE_HTTP_STATUS', 'status': reply['status']}, None
    if 'signature' in reply:
        text = encode(signatures[reply['signature']]) + '\n'
    elif 'line' in reply:
        text = texts[reply['line']]
    elif 'lineOctets' in reply:
        text = encode(shared.strict_base64(texts[reply['lineOctets']['line']].split(' ')[2][:-1])[reply['lineOctets']['from']:]) + '\n'
    else:
        text = reply.get('text', 'A' * reply.get('length', 0))
    if len(text.encode()) > 8192:
        return {'result': 'SUBTREE_HTTP_BODY_LIMIT'}, None
    data = shared.strict_base64(text[:-1]) if text.endswith('\n') else None
    if not data:
        return {'result': 'SUBTREE_RESPONSE_ENCODING'}, None
    if drop_time and len(data) == shared.SIG[key[2]] + 8 and shared.ml_dsa_verifies(key, origin, end, node, data, start):
        return {'result': 'SIGNED'}, data
    if len(data) != shared.SIG[key[2]]:
        return {'result': 'SUBTREE_SIGNATURE_LENGTH'}, None
    if not shared.ml_dsa_verifies(key, origin, end, node, bytes(8) + data, start):
        return {'result': 'SUBTREE_SIGNATURE'}, None
    return {'result': 'SIGNED'}, data


def derive(case, limit=63, time_at_start=False, drop_time=False, any_log=False, one_good_log=False, any_name=False):
    lines = [re.sub('<url:([a-z]+)>', r'http://127.0.0.1/\1', line) for line in case['policy']]
    policy = follow.read_policy(lines, count_ml_dsa_44=count_for(case))
    note = follow.read_side(case['note'], policy)
    urls = {words[1].encode(): words[3] for words in map(str.split, lines) if words[0] == 'witness' and len(words) == 4}
    start, end, size, origin = int(case['start']), int(case['end']), note['size'], note['origin']
    requests, reads = {server: {} for server in case['servers']}, []

    def failed(code, path=None):
        return {'expected': code, **({'path': path} if path else {}), 'requests': requests, 'tileReads': reads}

    rows = {follow.split_line(texts[name])[:2]: follow.split_line(texts[name])[2] for name in case['note']['lines']}
    if 'extension' in checkpoints[case['note']['checkpoint']]:
        return failed('SUBTREE_CHECKPOINT_EXTENSIONS')
    good = [follow.signs(key, note, rows[key[:2]]) and stamp(rows[key[:2]]) <= at + skew
            for key in policy[0] if (any_name or key[0] == origin) and key[:2] in rows]
    if not any_log and not (good and (any if one_good_log else all)(good)):
        return failed('SUBTREE_COLLECT_LOG_SIGNATURE')
    if end > size or not is_subtree(start, end):
        return failed('TLOG_TILES_RANGE')
    tree, ranges = checkpoints[case['note']['checkpoint']]['tree'], proof_ranges(0, size, start, end)
    if (start, end) != (0, size):
        reads.extend(follow.tiles_of(size, [(start, end), *ranges]))
    if case.get('abort') == 'start' or case.get('tile') == 'open':
        return failed('SUBTREE_COLLECT_ABORTED')
    if 'tile' in case:
        # A wrong partial tile cannot be named.
        assert len(reads) == 1 and '.p/' in reads[0]
        code = {'fails': 'SUBTREE_COLLECT_TILE', 'absent': 'TLOG_TILES_LENGTH', 'flip': 'TLOG_TILES_ROOT'}[case['tile']]
        return failed(code, None if case['tile'] == 'flip' else reads[0])
    if len(ranges) > limit:
        return failed('SUBTREE_COLLECT_PROOF_LIMIT')
    node, proof = follow.range_hash(tree, start, end), [follow.range_hash(tree, *part) for part in ranges]
    now, records, signed = at if time_at_start else case.get('later', at), [], []
    for name, key in policy[1].items():
        payload, url = rows.get(key[:2]), urls.get(name)
        code = ('WITNESS_NO_URL' if url is None else 'WITNESS_URL' if not url.startswith('http://') else 'WITNESS_NO_LINE' if payload is None
                else 'CHECKPOINT_TIMESTAMP_ZERO' if stamp(payload) == 0 else 'CHECKPOINT_FUTURE' if stamp(payload) > now + skew
                else None if shared.ml_dsa_verifies(key, origin, size, note['root'], payload) else 'CHECKPOINT_SIGNATURE')
        if code:
            records.append({'name': name.decode(), 'result': code})
            continue
        server, identity = url.rsplit('/', 1)[1], next(item for item in keys if keys[item] == key)
        body = (f'subtree {start} {end}\n{encode(node)}\n' + ''.join(encode(part) + '\n' for part in proof)
                + f"\n{note['body']}\n\u2014 {key[0]} {encode(key[1] + payload)}\n")
        requests[server][identity] = [f'POST /sign-subtree {digest(body.encode())}']
        # A changed rule can ask a witness that has no scripted answer.
        record, value = answer(case['servers'][server].get(identity, {'status': 500}), key, origin, start, end, node, drop_time)
        records.append({'name': name.decode(), **record})
        if value:
            signed.append((name, value))
    return {'expected': 'COLLECTED', 'requests': requests, 'tileReads': reads, 'rootHex': node.hex(), **quorum_result(policy, [name for name, _ in signed]),
            'signatures': [{'name': name.decode(), 'sha256': digest(value)} for name, value in signed], 'witnesses': records}


def derive_offline(case, any_origin=False, repeated=False):
    policy = follow.read_policy(case['policy'], count_ml_dsa_44=count_for(case))
    item = case['subtree']
    start, end, node, origin = int(item['start']), int(item['end']), bytes.fromhex(item['rootHex']), item['origin']
    if not any_origin and origin not in [key[0] for key in policy[0]]:
        return {'expected': 'SUBTREE_SIGNATURES_ORIGIN'}
    if not is_subtree(start, end):
        return {'expected': 'SUBTREE_CONTEXT'}
    given = [(keys[pair['key']], signatures[pair['signature']]) for pair in case['signatures']]
    if not repeated and len({key[:2] for key, _ in given}) != len(given):
        return {'expected': 'SUBTREE_SIGNATURES_DUPLICATE'}
    counted = []
    for name, key in policy[1].items():
        for value in [value for other, value in given if other == key]:
            if not shared.ml_dsa_verifies(key, origin, end, node, bytes(8) + value, start):
                return {'expected': 'SUBTREE_SIGNATURE', 'keyIDHex': key[1].hex()}
            counted.append(name)
    listed = list(policy[1].values())
    return {'expected': 'VERIFIED', **quorum_result(policy, counted), 'counted': [name.decode() for name in counted],
            'notListed': [{'keyName': key[0], 'keyIDHex': key[1].hex()} for key, _ in given if key not in listed]}


GROUPS = {
    'cases': (52, 'subtree-collect-', derive, ('expected', 'path', 'requests', 'tileReads', 'rootHex', 'quorumMet', 'quorumNone', 'signatures', 'witnesses')),
    'offlineCases': (17, 'subtree-collect-offline-', derive_offline, ('expected', 'keyIDHex', 'quorumMet', 'quorumNone', 'counted', 'notListed')),
}
for group, (count, _, function, fields) in GROUPS.items():
    assert len(vector[group]) == len({case['id'] for case in vector[group]}) == count
    for case in vector[group]:
        actual, expected = function(case), {field: case[field] for field in fields if field in case}
        assert actual == expected, (case['id'], {field: (actual.get(field), expected.get(field)) for field in fields if actual.get(field) != expected.get(field)})


def changed(group, **rule):
    _, prefix, function, _ = GROUPS[group]
    return {case['id'].removeprefix(prefix) for case in vector[group] if function(case, **rule) != function(case)}


controls = {
    'a proof can have 64 hashes': (changed('cases', limit=64), {'proof-of-64-hashes'}),
    'witness lines are checked at the time of the start': (changed('cases', time_at_start=True), {'witness-line-is-in-time-after-the-tiles-are-read'}),
    'a checkpoint signature with its time counts': (changed('cases', drop_time=True), {'response-is-the-checkpoint-signature-with-its-time'}),
    'the log signature is not checked': (changed('cases', any_log=True), {'no-log-line', 'log-line-is-in-the-future', 'second-log-line-is-damaged', 'log-is-not-listed', 'log-line-is-of-another-listed-log'}),
    'a line of another listed log counts': (changed('cases', any_name=True), {'log-line-is-of-another-listed-log'}),
    'one good log line is enough': (changed('cases', one_good_log=True), {'second-log-line-is-damaged'}),
    'the origin of an offline check is not checked': (changed('offlineCases', any_origin=True), {'unlisted-origin'}),
    'a repeated key is counted': (changed('offlineCases', repeated=True), {'repeated-key', 'repeated-unlisted-key'}),
}
for control, (actual, expected) in controls.items():
    assert actual and actual == expected, (control, sorted(actual), sorted(expected))
print(f"subtree collect vectors verified: {len(vector['cases'])} cases, {len(vector['offlineCases'])} offline;",
      '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
