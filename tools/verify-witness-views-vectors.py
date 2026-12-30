#!/usr/bin/env python3
"""Independently check vectors/witness-views.json.

Derives the result of each witness, the comparisons, the tiles read, the evidence and the
overall result without the Node reference, and compares them with the stored ones
afterwards. Trees, proofs and log lines use the functions of
tools/verify-checkpoint-follow-vectors.py, policies and signatures tools/tlog_policy_verify.py.
Red controls change one rule each and must change exactly the listed cases.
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
vector = json.loads((root / 'vectors/witness-views.json').read_bytes())
# The functions read these names of their module.
follow.vector = vector
follow.start, follow.skew = at, skew = vector['at'], vector['maxFutureSkew']
follow.checkpoints = checkpoints = {'one': follow.rotation['checkpoints']['one'], **vector['checkpoints']}
follow.vkeys = {**follow.policies['vkeys'], **{name: follow.verifier_text(key) for name, key in {**follow.rotation['keys'], **vector['keys']}.items()}}
follow.texts = texts = {**follow.policies['lines'], **{name: line['text'] for name, line in {**follow.rotation['lines'], **vector['lines']}.items()}}
digest = lambda text: hashlib.sha256(text.encode()).hexdigest()
for path, expected in vector['sourceVectors'].items():
    assert hashlib.sha256((root / path).read_bytes()).hexdigest() == expected, path
for name, item in vector['checkpoints'].items():
    actual = follow.range_hash(item['tree'], 0, int(item['size'])).hex()
    assert item['size'] == item['tree']['size'] and (actual == item['rootHex']) != item.get('rootIsNotOfTree', False), name
for name, line in vector['lines'].items():
    role, target = vector['keys'][line['key']]['role'], checkpoints[line['checkpoint']]
    key, (key_name, identifier, payload) = shared.verifier_key(follow.vkeys[line['key']].encode(), role), follow.split_line(line['text'])
    assert (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == int(line['timestamp']), name
    # Time zero is not a time, so the shared check refuses it.
    good = shared.ml_dsa_verifies(key, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload)
    assert good != line.get('damaged', False) or line['timestamp'] == '0', name

POLICY_LIMIT = 1048576
BODY_LIMIT = POLICY_LIMIT - 7 + 6449


def read_note(side, policy):
    """The note with its filler lines. `logs` is empty if no listed log key signed it."""
    note = follow.read_side({'checkpoint': side['checkpoint'], 'lines': side['lines']}, policy)
    filler = [f"\u2014 filler.example/{i} {shared.base64.b64encode(bytes([i + 1] * 5)).decode()}\n" for i in range(side.get('fill', 0))]
    if 'fillOctets' in side:
        filler.append(f"\u2014 filler.example/large {shared.base64.b64encode(bytes([1]) * side['fillOctets']).decode()}\n")
    note['note'] += ''.join(filler)
    note['bytes'] = len(note['note'].encode())
    note['count'] = len(side['lines']) + len(filler)
    note['rows'] = {follow.split_line(texts[name])[:2]: follow.split_line(texts[name])[2] for name in side['lines']}
    note['extended'] = 'extension' in checkpoints[side['checkpoint']]
    return note


def log_line_acceptable(note, policy):
    """The full rule for a log line: every matching line verifies, in time, without extension lines."""
    matching = [(key, note['rows'][key[:2]]) for key in policy[0] if key[0] == note['origin'] and key[:2] in note['rows']]
    return bool(matching) and all(
        follow.signs(key, note, payload) and (key[2] == 'ed25519' or not note['extended'] and int.from_bytes(payload[:8], 'big') <= at + skew)
        for key, payload in matching)


def witness_line(note, key, max_age):
    payload = note['rows'].get(key[:2])
    if payload is None:
        return 'MONITOR_WITNESS_SIGNATURE'
    time = int.from_bytes(payload[:8], 'big')
    if time == 0 or time > at + skew:
        return 'MONITOR_WITNESS_TIME'
    if at - time > max_age:
        return 'MONITOR_STALE'
    return 'VALID' if shared.ml_dsa_verifies(key, note['origin'], note['size'], note['root'], payload) else 'MONITOR_WITNESS_SIGNATURE'


def readable(reply, policy):
    """A 404, or a 200 whose body is UTF-8 and within the limit."""
    if reply.keys() & {'silent', 'close', 'cut'}:
        return False
    if reply.get('status', 200) != 200:
        return reply['status'] == 404
    if 'bodyHex' in reply:
        try:
            return len(bytes.fromhex(reply['bodyHex']).decode().encode()) <= BODY_LIMIT
        except UnicodeDecodeError:
            return False
    size = read_note(reply, policy)['bytes'] if 'checkpoint' in reply else reply.get('length', 0)
    return size <= BODY_LIMIT


def failed_clocks(case):
    """The servers whose answer meets a clock that fails, and the number of clock readings."""
    values = case.get('clock', ['at'])
    replies = sorted((reply.get('afterReads', 0), name) for name, reply in case['servers'].items() if name in case['prefixes'].values()
                     and not case.get('abort') and readable(reply, case_policy(case)))
    # The order is known only if each answer waits for the ones before it.
    assert len(set(values)) == 1 or [after for after, _ in replies] == list(range(len(replies)))
    return {name for i, (_, name) in enumerate(replies) if values[min(i, len(values) - 1)] != 'at'}, len(replies)


def ask(case, name, key, policy, origin):
    """The report of one witness and its view, if the view takes part."""
    if name not in case['prefixes']:
        return {'name': name, 'result': 'WITNESS_NO_PREFIX'}, None
    reply = case['servers'][case['prefixes'][name]]
    if case.get('abort') or reply.get('silent'):
        return {'name': name, 'result': 'WITNESS_ABORTED'}, None
    if reply.get('close') or reply.get('cut'):
        return {'name': name, 'result': 'WITNESS_NETWORK'}, None
    if reply.get('status') == 404:
        return {'name': name, 'result': 'WITNESS_NO_CHECKPOINT'}, None
    if reply.get('status', 200) != 200:
        return {'name': name, 'result': 'MONITOR_HTTP_STATUS', 'status': reply['status']}, None
    if 'checkpoint' not in reply:
        assert reply.get('length') in (None, 0, BODY_LIMIT + 1)
        return {'name': name, 'result': 'MONITOR_RESPONSE'}, None
    note = read_note(reply, policy)
    if note['count'] > 65 or note['bytes'] > BODY_LIMIT:
        return {'name': name, 'result': 'MONITOR_RESPONSE'}, None
    if note['origin'] != origin:
        return {'name': name, 'result': 'MONITOR_ORIGIN'}, None
    if not note['logs']:
        return {'name': name, 'result': 'MONITOR_LOG_SIGNATURE'}, None
    code = 'WITNESS_VIEWS_CLOCK' if case['prefixes'][name] in failed_clocks(case)[0] else witness_line(note, key, case['maxAge']) if log_line_acceptable(note, policy) else 'MONITOR_LOG_SIGNATURE'
    return {'name': name, 'result': code, 'size': str(note['size']), 'rootHex': note['root'].hex()}, {**note, 'source': name, 'tree': checkpoints[reply['checkpoint']].get('tree')}


def case_policy(case):
    legacy = count_for(case)
    return follow.read_policy(case['policy'], count_ml_dsa_44=legacy)


def derive(case, stored_only=False, any_line=False, absent_is_fine=False, stop_at_fault=False, drop_bad_views=False, fault_is_fine=False, clock_first=False, drop_untimed=False):
    policy = case_policy(case)
    stored = {**read_note(case['stored'], policy), 'source': 'stored', 'tree': checkpoints[case['stored']['checkpoint']].get('tree')}
    requests = {name: [] for name in case['servers']}
    if not stored['logs']:
        return {'expected': 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', 'note': 'stored', 'requests': requests, 'tileReads': []}
    if not case.get('abort'):
        path = '/' + case.get('path', '').strip('/') + ('/' if case.get('path') else '')
        for name in case['prefixes'].values():
            requests[name] = [f"GET {path}{digest(stored['origin'])}/checkpoint"]
    answers = [ask(case, name.decode(), key, policy, stored['origin']) for name, key in policy[1].items()]
    reports = [report for report, _ in answers]
    everyone = [stored] + [view for report, view in answers if view and not (drop_bad_views and report['result'] != 'VALID') and not (drop_untimed and report['result'] == 'WITNESS_VIEWS_CLOCK')]
    distinct = []
    for item in everyone:
        if all((item['size'], item['root']) != (other['size'], other['root']) for other in distinct):
            distinct.append(item)
    evidence, unverified, reads = [], {}, []

    def fork(first, second, computed=None, proof=()):
        evidence.append({'sources': [first['source'], second['source']], 'noteSha256': [digest(first['note']), digest(second['note'])],
                         'computedRootHex': computed and computed.hex(), 'proof': [item.hex() for item in proof]})

    for item in distinct:
        if item['size'] == 0 and item['root'] != follow.EMPTY and len(everyone) > 1:
            fork(item, next(other for other in everyone if other is not item))
    sizes = sorted({item['size'] for item in distinct} - {0})
    groups = [[item for item in distinct if item['size'] == size] for size in sizes]
    for first, *others in groups:
        for other in others:
            fork(first, other)

    def tiles_verify(small, large):
        paths, fault = follow.tiles_for(large['size'], small['size']), case.get('tiles', {}).get(large['source'])
        reads.extend(entry for entry in (f"{large['source']} {path}" for path in paths) if entry not in reads)
        if fault is None:
            return True
        code = {'fails': 'CHECKPOINT_FOLLOW_TILE', 'absent': 'TLOG_TILES_LENGTH', 'flip': 'TLOG_TILES_ROOT'}[fault]
        assert fault != 'flip' or all('.p/' in path for path in paths)
        unverified.setdefault(large['source'], {'source': large['source'], 'size': str(large['size']), 'code': code, **({} if fault == 'flip' else {'path': paths[0]})})
        return False

    for index, group in enumerate(groups):
        for small in group:
            if stored_only and small is not stored and not any(stored in later for later in groups[index + 1:]):
                continue
            for later in groups[index + 1:]:
                if stop_at_fault and unverified:
                    break
                verified = [large for large in later if tiles_verify(small, large)]
                for large in verified:
                    computed = follow.range_hash(large['tree'], 0, small['size'])
                    if computed != small['root']:
                        fork(small, large, computed, [follow.range_hash(large['tree'], *part) for part in follow.proof_ranges(0, large['size'], small['size'])])
                if verified and not stored_only:
                    break
    fine = {'VALID', 'WITNESS_NO_PREFIX'}
    if any_line:
        fine |= {'MONITOR_WITNESS_SIGNATURE', 'MONITOR_WITNESS_TIME', 'MONITOR_STALE'}
    if absent_is_fine:
        fine |= {'WITNESS_NO_CHECKPOINT'}
    complete = (fault_is_fine or not unverified) and all(report['result'] in fine for report in reports)
    failed, count = failed_clocks(case)
    values = case.get('clock', ['at'])
    # A consistent result needs one more reading.
    if failed and (clock_first or not evidence) or not evidence and complete and values[min(count, len(values) - 1)] != 'at':
        return {'expected': 'WITNESS_VIEWS_CLOCK', 'requests': requests, 'tileReads': reads}
    result = 'INCONSISTENT' if evidence else 'CONSISTENT' if complete else 'INCOMPLETE'
    newest = None
    if result == 'CONSISTENT':
        top = max(item['size'] for item in distinct)
        item = next(item for item in distinct if item['size'] == top)
        settings = {'at': at, 'maxFutureSkew': skew, **({} if item is stored else {'maxAge': case['maxAge']})}
        newest = {'source': item['source'], 'size': str(top), 'noteSha256': digest(item['note']), 'policy': 'CHECKPOINT_ENCODING' if item['bytes'] > POLICY_LIMIT else follow.policy_result(item['note'], policy, settings)}
    return {'expected': result, 'requests': requests, 'tileReads': reads, 'witnesses': reports, 'evidence': evidence, 'unverified': list(unverified.values()), 'newest': newest}


FIELDS = ('expected', 'note', 'requests', 'tileReads', 'witnesses', 'evidence', 'unverified', 'newest')
short = lambda case: case['id'].removeprefix('witness-views-')
if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 61
    for case in vector['cases']:
        actual, expected = derive(case), {field: case[field] for field in FIELDS if field in case}
        assert actual == expected, (case['id'], {field: (actual.get(field), expected.get(field)) for field in FIELDS if actual.get(field) != expected.get(field)})
        # The stored evidence holds from its own fields.
        for item in case.get('evidence', []):
            sides = {'stored': case['stored'], **{name: case['servers'][server] for name, server in case['prefixes'].items()}}
            small, large = sorted((read_note(sides[name], case_policy(case)) for name in item['sources']), key=lambda note: note['size'])
            if item['computedRootHex'] is None:
                assert follow.contradicts(small, large) and not item['proof'], case['id']
            else:
                computed = bytes.fromhex(item['computedRootHex'])
                assert computed != small['root'] and follow.holds(small['size'], large['size'], computed, large['root'], [bytes.fromhex(part) for part in item['proof']]), case['id']

    changed = lambda **rule: {short(case) for case in vector['cases'] if derive(case, **rule)['expected'] != case['expected']}
    bad_line = {'witness-line-is-stale', 'witness-line-is-damaged', 'witness-line-is-missing', 'witness-line-is-of-other-witness',
                'witness-line-is-in-the-future', 'witness-line-has-timestamp-zero', 'one-address-with-the-line-of-one-witness'}
    bad_fork = {short(case) for case in vector['cases'] if case['expected'] == 'INCONSISTENT' and all(
        any(name != 'stored' and next(item for item in case['witnesses'] if item['name'] == name)['result'] != 'VALID' for name in entry['sources']) for entry in case['evidence'])}
    controls = {
        'views are compared with the stored checkpoint only': (changed(stored_only=True), {'views-fork-from-each-other', 'each-side-of-the-evidence-has-65-lines', 'views-fork-and-one-witness-line-is-stale'}),
        'a bad witness line permits a consistent result': (changed(any_line=True), bad_line),
        'a 404 permits a consistent result': (changed(absent_is_fine=True), {'one-witness-answers-404', 'all-witnesses-answer-404'}),
        'a tile fault ends the comparison': (changed(stop_at_fault=True), {'middle-tiles-fail-and-ends-fork'}),
        'a tile fault permits a consistent result': (changed(fault_is_fine=True), {'middle-tiles-fail-and-ends-agree', 'largest-tiles-fail', 'a-failed-read-is-not-repeated'}),
        'a view with a bad line is dropped': (changed(drop_bad_views=True), bad_fork),
    }
    for control, (actual, expected) in controls.items():
        assert actual and actual == expected, (control, sorted(actual), sorted(expected))
    print(f"witness views vectors verified: {len(vector['cases'])} cases;", '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
