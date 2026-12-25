#!/usr/bin/env python3
"""Independently check vectors/witness-collect-clock.json.

The requests, results and checkpoints are derived from the replies and the values of the
clock with a small model of the rule: within one call the time is the largest value read so
far. Policies, notes and signatures are checked with the model of
tools/verify-witness-collect-vectors.py. Rules that differ in one point must change named
cases. A series of random calls then shows that a call whose log line passes at the start
never fails later because of the time, and that the plain clock breaks this.
"""

import importlib.util
import json
import random
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_collect', root / 'tools/verify-witness-collect-vectors.py')
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)
vector = json.loads((root / 'vectors/witness-collect-clock.json').read_bytes())
record = collect.sha(b'\0' + (vector['recordPrefixAscii'] + '0').encode())
collect.checkpoints = {name: (c['origin'], int(c['size']), bytes.fromhex(c['rootHex'])) for name, c in vector['checkpoints'].items()}
assert vector['recordCount'] == 1 and collect.checkpoints == {'one': ('log.example/clock', 1, record)}
keys = {name: collect.shared.verifier_key(collect.verifier_text(key).encode(), key['role']) for name, key in vector['keys'].items()}
for name, line in vector['lines'].items():
    key, (key_name, identifier, payload) = keys[line['key']], collect.split(line['text'])
    assert key[2] == 'ml-dsa-87' and (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == line['timestamp']
    assert collect.ml_dsa_valid(key, line['checkpoint'], payload), name
assert {line['timestamp'] - vector['at'] for line in vector['lines'].values()} == {0, 100}


class Failed(Exception):
    pass


class Clock:
    """The time of one call. `rule` selects what a read gives after earlier reads."""

    def __init__(self, values, rule='largest'):
        self.values, self.rule, self.seen, self.reads = values, rule, [], 0

    def read(self):
        value = self.values[self.reads]
        self.reads += 1
        if value == 'throws':
            raise Failed('CASE_CLOCK')
        if type(value) is not int or not 0 <= value < 2**53:
            raise Failed('WITNESS_COLLECT_CLOCK')
        self.seen.append(value)
        return {'largest': max(self.seen), 'plain': value, 'first': self.seen[0], 'smallest': min(self.seen)}[self.rule]


def derive(case, rule='largest', fixed=None):
    """One call. `fixed` names a place that uses 30 seconds and not the setting."""
    skew = lambda place: 30 if place == fixed else case['maxFutureSkew']
    clock, lines = Clock(case['clock'], rule), vector['lines']
    origin, size, tree = collect.checkpoints[case['checkpoint']]
    body = f'{origin}\n{size}\n{collect.b64(tree)}\n'
    rows = [lines[name]['text'] for name in case['lines']]
    text = '\n'.join(re.sub(r'<([a-z0-9]+)>', lambda match: collect.verifier_text(vector['keys'][match[1]]),
                            re.sub(r'<url:([a-z0-9]+)>', r'http://\1.invalid', line)) for line in case['policy']) + '\n'
    policy = collect.shared.parse_policy(text.encode())
    requests = {name: [] for name in case['replies']}

    def check(now, allowed):
        return collect.shared.check_note(f"{body}\n{''.join(rows)}", policy, {'at': now, 'maxFutureSkew': allowed})

    result = {'requests': requests, 'tileReads': []}
    try:
        started = clock.read()
        check(started, case['maxFutureSkew'])
        reports, received = {}, []
        for name in ('w1', 'w2'):
            if name not in case['replies']:
                continue
            held = [line for line in lines if line in case['lines'] and lines[line]['key'] == name]
            assert not held or case['keepLines'] is True
            if held and lines[held[0]]['timestamp'] <= started + skew('held'):
                reports[name] = 'KEPT'
                continue
            requests[name].append(collect.digest(f"old 0\n\n{body}\n{lines['log']['text']}"))
            reply = case['replies'][name][0] if case['replies'][name] else {'status': 500}
            # The second witness waits until the clock was read for the first one.
            assert reply.get('afterClockReads', 0) <= clock.reads
            if reply.get('close') or reply['status'] != 200:
                reports[name] = 'WITNESS_NETWORK'
                continue
            now = clock.read()
            line, = reply['lines']
            assert lines[line]['key'] == name and not held
            reports[name] = 'ADDED' if lines[line]['timestamp'] <= now + skew('received') else 'ADD_CHECKPOINT_RESPONSE_TIME'
            if reports[name] == 'ADDED':
                received.append(lines[line]['text'])
        rows += received
        code, counted, _, _ = check(clock.read(), skew('final'))
    except (Failed, collect.shared.Refused) as error:
        return {'expected': str(error), **result, 'clockReads': clock.reads}
    return {'expected': 'QUORUM_MET' if code == 'VALID' else 'QUORUM_NOT_MET', **result, 'clockReads': clock.reads,
            'noteSha256': collect.digest(f"{body}\n{''.join(rows)}"), 'counted': [item['name'] for item in counted] if code == 'VALID' else None,
            'witnesses': [{'name': name, 'result': value} for name, value in reports.items()]}


def random_call(source, rule):
    """The times of a call whose log line passes at the start. Tells whether it fails later."""
    log, skew = 1000, source.randint(0, 60)
    values = [log - skew + source.randint(0, 40)] + [log + source.randint(-150, 150) for _ in range(source.randint(1, 5))]
    clock = Clock(values, rule)
    times = [clock.read() for _ in values]
    assert log <= times[0] + skew
    received = [log + source.randint(0, 100) for _ in times[1:-1]]
    accepted = [stamp for stamp, now in zip(received, times[1:-1]) if stamp <= now + skew]
    return log > times[-1] + skew, any(stamp > times[-1] + skew for stamp in accepted)


FIELDS = ('expected', 'requests', 'tileReads', 'clockReads', 'noteSha256', 'counted', 'witnesses')
stored_result = lambda case: {field: case[field] for field in FIELDS if field in case}
short = lambda case: case['id'].removeprefix('witness-collect-clock-')
if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 46
    for case in vector['cases']:
        outcome = derive(case)
        assert outcome == stored_result(case), (case['id'], outcome, stored_result(case))
    changed = lambda **rule: {short(case) for case in vector['cases'] if derive(case, **rule) != stored_result(case)}
    limits = lambda place: {f'{place}-after-the-limit-of-10', f'{place}-at-the-limit-of-40'}
    fast = {'a-fast-reading', 'a-fast-first-reading'}
    back = {'back-at-the-end', 'back-after-the-start', 'back-for-the-second-witness', 'back-and-forward-again'}
    # The last read is the one that makes these lines count or be accepted.
    later = {f'{case}-the-limit-of-{skew}' for case in ('received-line-at', 'final-check-at', 'held-line-after') for skew in (10, 40)}
    # The lines of these cases are later than 30 seconds at every read.
    other = {'time-zero', 'log-line-at-the-limit-of-40'}
    controls = {
        'the plain clock': (changed(rule='plain'), back | fast),
        'the first value': (changed(rule='first'), {'a-fast-reading'} | later),
        'the smallest value': (changed(rule='smallest'), back | fast | later),
        '30 seconds for a held line': (changed(fixed='held'), limits('held-line')),
        '30 seconds for a received line': (changed(fixed='received'), limits('received-line') | other | {'a-fast-reading-one-less'}),
        '30 seconds in the final check': (changed(fixed='final'), limits('final-check') | other | {'held-line-at-the-limit-of-40', 'held-line-after-the-limit-of-40', 'received-line-at-the-limit-of-40'}),
    }
    for control, (actual, expected) in controls.items():
        assert actual == expected, (control, sorted(actual))

    RUNS, broken = 20000, {}
    for rule in ('largest', 'plain'):
        source = random.Random(20261224)
        outcomes = [random_call(source, rule) for _ in range(RUNS)]
        broken[rule] = [sum(column) for column in zip(*outcomes)]
    assert broken['largest'] == [0, 0] and min(broken['plain']) > 0, broken
    print(f"witness-collect-clock vectors verified: {len(vector['cases'])} cases;", '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()),
          f"; {RUNS} random calls keep the property and the plain clock breaks it {broken['plain']} times")
