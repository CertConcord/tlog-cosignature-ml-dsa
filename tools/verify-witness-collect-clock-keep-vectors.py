#!/usr/bin/env python3
"""Independently check vectors/witness-collect-clock-keep.json.

The requests, results and checkpoints are derived from the replies, the values of the clock
and the times in the lines. Within one call the time is the largest value read so far, and
the clock is read at the start, for a response with status 200 and at the end. Policies,
notes, proofs and signatures are checked with the model of
tools/verify-witness-collect-vectors.py. Clients that read the clock in a wrong way only
with keepLines, or only when a line stays, must change named cases.
"""

import importlib.util
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_collect', root / 'tools/verify-witness-collect-vectors.py')
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)
read = lambda path: json.loads((root / path).read_bytes())
vector, held = read('vectors/witness-collect-clock-keep.json'), read('vectors/witness-collect-keep-lines.json')
for path, expected in vector['sourceVectors'].items():
    assert collect.sha((root / path).read_bytes()).hex() == expected, path
assert vector['at'] == held['at'] and 'keys' not in vector and 'lines' not in vector
collect.vkeys.update({name: collect.verifier_text(key) for name, key in held['keys'].items()})
collect.texts.update({name: line['text'] for name, line in held['lines'].items()})
stamp = lambda text: int.from_bytes(collect.split(text)[2][:8], 'big')
used = {name for case in vector['cases'] for name in case['lines'] + [line for replies in case['replies'].values() for reply in replies for line in reply.get('lines', [])]}
assert used == {'log-next', 'w1', 'w2', 'w3', 'w2-second', 'w1-far-future'}
for name in used - {'log-next'}:
    key = collect.shared.verifier_key(collect.vkeys[held['lines'][name]['key']].encode(), 'witness')
    assert key[2] == 'ml-dsa-87' and collect.split(collect.texts[name])[:2] == key[:2] and collect.ml_dsa_valid(key, 'next', collect.split(collect.texts[name])[2]), name
assert {name: stamp(collect.texts[name]) - vector['at'] for name in used} == {'log-next': -100, 'w1': 0, 'w2': 0, 'w3': 0, 'w2-second': 10, 'w1-far-future': 130}


class Failed(Exception):
    pass


def derive(case, wrong=None, only='keepLines', shift=0):
    """One call. `wrong` names a fault that applies with keepLines, or only if a line stays."""
    skew, reads, seen, kept = case['maxFutureSkew'], 0, [], set()
    faulty = lambda name: wrong == name and (only == 'keepLines' or bool(kept))

    def raw():
        nonlocal reads
        reads += 1
        return case['clock'][reads - 1]

    def now():
        value = raw()
        if not 0 <= value < 2**53 and not (faulty('checked after the maximum') and seen):
            raise Failed('WITNESS_COLLECT_CLOCK')
        seen.append(value)
        if faulty('the plain clock'):
            return value
        if faulty('the first value'):
            return max(seen[0], value)
        if faulty('the value before'):
            return max(seen[-2:])
        return max(seen)

    def extra(name):
        value = now()
        return raw() if faulty(name) else value

    origin, size, tree = collect.checkpoints[case['checkpoint']]
    body, rows = f'{origin}\n{size}\n{collect.b64(tree)}\n', [collect.texts[name] for name in case['lines']]
    text = '\n'.join(re.sub(r'<([a-z0-9-]+)>', lambda match: collect.vkeys[match[1]], re.sub(r'<url:([a-z0-9]+)>', r'http://\1.invalid', line)) for line in case['policy']) + '\n'
    policy = collect.shared.parse_policy(text.encode())
    witnesses = {name.decode(): key for name, key in policy[1].items()}
    address = dict(re.findall(r'^witness (\S+) \S+ http://([a-z0-9]+)\.invalid$', text, re.M))
    assert list(address) == list(witnesses) and case['keepLines'] is True
    requests, tile_reads = {server: [] for server in case['replies']}, []
    check = lambda at: collect.shared.check_note(f"{body}\n{''.join(rows)}", policy, {'at': at, 'maxFutureSkew': skew})
    row_of = lambda key, lines: next((row for row in lines if collect.split(row)[:2] == key[:2]), None)
    request = lambda old, proof: collect.digest(f"old {old}\n{''.join(collect.b64(item) + chr(10) for item in proof)}\n{body}\n{collect.texts['log-next']}")
    reports, received = {}, {}
    try:
        started = now()
        check(started)
        present = {name: row_of(key, rows) for name, key in witnesses.items()}
        kept |= {name for name, row in present.items() if row and stamp(row) <= started + skew}
        reports = {name: {'name': name, 'result': 'KEPT'} for name in witnesses}
        groups = {}
        for name in witnesses:
            if name not in kept:
                groups.setdefault(address[name], []).append(name)
        early = {server: now() for server in groups} if faulty('read before the request') else {}
        for server, members in groups.items():
            old, proof, fault = 0, [], None
            for reply in case['replies'][server]:
                # This witness answers after the clock was read for the one before it.
                assert reply.get('afterClockReads', 0) <= reads
                requests[server].append(request(old, proof))
                if reply.get('close'):
                    fault = {'result': 'WITNESS_NETWORK'}
                elif reply['status'] == 409:
                    if faulty('read after a 409'):
                        now()
                    old = int(reply['body'])
                    if old > size:
                        fault = {'result': 'WITNESS_AHEAD', 'latestSize': str(old)}
                    else:
                        tile_reads.append(f'tile/0/000.p/{size}')
                        proof = collect.subproof(old, collect.leaf[:size])
            if fault:
                for name in members:
                    reports[name].update(fault)
                continue
            assert reply['status'] == 200
            answer, at = [collect.texts[name] for name in reply['lines']], early.get(server)
            for index, name in enumerate(members):
                if at is None or index and faulty('read for each witness'):
                    at = extra('a second value for a response')
                line = row_of(witnesses[name], answer)
                reports[name]['result'] = 'ADDED' if stamp(line) <= at + skew + shift else 'ADD_CHECKPOINT_RESPONSE_TIME'
                if reports[name]['result'] == 'ADDED':
                    received[name] = line
            if wrong == 'the line that stays is replaced':
                received.update({name: row_of(witnesses[name], answer) for name in kept if row_of(witnesses[name], answer)})
        for name in witnesses:
            if name in received and present[name]:
                rows[rows.index(present[name])] = received[name]
            elif name in received:
                rows.append(received[name])
        code, counted, _, _ = check(max(seen) if faulty('no read at the end') else extra('a second value at the end'))
    except (Failed, collect.shared.Refused) as error:
        return {'expected': str(error), 'requests': requests, 'tileReads': tile_reads, 'clockReads': reads}
    met = code == 'VALID'
    return {'expected': 'QUORUM_MET' if met else 'QUORUM_NOT_MET', 'requests': requests, 'tileReads': tile_reads, 'clockReads': reads,
            'noteSha256': collect.digest(f"{body}\n{''.join(rows)}"), 'counted': [item['name'] for item in counted] if met else None, 'witnesses': list(reports.values())}


FIELDS = ('expected', 'requests', 'tileReads', 'clockReads', 'noteSha256', 'counted', 'witnesses')
stored_result = lambda case: {field: case[field] for field in FIELDS if field in case}
if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 20
    for case in vector['cases']:
        outcome = derive(case)
        assert outcome == stored_result(case), (case['id'], outcome, stored_result(case))

    def changed(**fault):
        """The cases with another result. Another number of clock reads alone is not one."""
        return {case['id'].removeprefix('witness-collect-clock-keep-') for case in vector['cases']
                if {**derive(case, **fault), 'clockReads': None} != {**stored_result(case), 'clockReads': None}}

    twice, two = 'ahead-and-then-back-twice', 'one-response-with-two-lines'
    after = {'back-after-the-start', 'new-line-for-the-one-that-stays', 'later-line-is-replaced'}
    ahead = {'ahead-at-the-response', twice, two + '-and-back'}
    stays = {'lost-connection-and-a-later-line-one-less', 'no-read-for-a-409-that-ends-the-requests'}
    back = after | ahead | {'back-at-the-end', 'ahead-at-the-start'}
    # The cases that change when the fault needs a line that stays. The last value tells whether
    # the case without such a line changes too when the fault needs only keepLines.
    faults = {
        'the plain clock': (back | {'back-at-the-response'}, True),
        'a second value for a response': (back | {'negative-at-the-end', two, 'no-read-for-a-409-before-a-line'}, True),
        'the first value': (ahead, False),
        'checked after the maximum': ({'negative-at-the-response', 'negative-at-the-end'}, False),
        'the value before': (after | {twice, 'ahead-at-the-start'}, True),
        'read for each witness': ({two}, False),
        # The negative value is then read before the request, so none is sent.
        'read before the request': (stays | {'negative-at-the-response'}, False),
        'a second value at the end': (back | stays, True),
        'no read at the end': ({'negative-at-the-end', 'lost-connection-and-a-later-line'}, False),
        'read after a 409': ({'no-read-for-a-409-before-a-line', 'no-read-for-a-409-that-ends-the-requests'}, False),
    }
    for fault, (expected, without) in faults.items():
        for only, more in (('a line stays', set()), ('keepLines', {'no-line-stays'} if without else set())):
            actual = changed(wrong=fault, only=only)
            assert actual == expected | more, (fault, only, sorted(actual ^ (expected | more)))
    assert changed(wrong='the line that stays is replaced') == {'new-line-for-the-one-that-stays'}
    assert changed(shift=1) == {'ahead-at-the-response-one-less', two, 'no-read-for-a-409-before-a-line'}
    assert changed(shift=-1) == ahead | {'ahead-at-the-start'}
    print(f"witness-collect-clock-keep vectors verified: {len(vector['cases'])} cases; {len(faults)} wrong ways to read the clock change named cases, with keepLines and with a line that stays")
