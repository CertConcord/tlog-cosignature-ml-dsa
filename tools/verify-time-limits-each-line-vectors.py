#!/usr/bin/env python3
"""Independently check vectors/time-limits-each-line.json.

Verifies each signed line, reads its time from its text, and derives the result of each call
from the rules of the draft. A line is in the future if its time is later than `at` plus
`maxFutureSkew`, and old if `at` minus its time is more than `maxAge`. Red controls give the
limit to some of the items of a list only, or lose it beside another setting, and must change
the listed cases.
"""

import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
vector = json.loads((root / 'vectors/time-limits-each-line.json').read_bytes())
PREFIX = 'time-limits-each-line-'
LOGS, WITNESSES, MAX = ['log1', 'log2', 'log3'], ['w1', 'w2', 'w3'], 2**53 - 1

follow.vector = vector
checkpoints, times = vector['checkpoints'], {}
for name, item in checkpoints.items():
    assert item['size'] == item['tree']['size'] and follow.range_hash(item['tree'], 0, int(item['size'])).hex() == item['rootHex'], name
keys = {name: shared.verifier_key(follow.verifier_text(key).encode(), key['role']) for name, key in vector['keys'].items()}
assert list(keys) == LOGS + WITNESSES and all(key[2] == 'ml-dsa-87' for key in keys.values())
for name, line in vector['lines'].items():
    target, (key_name, identifier, payload) = checkpoints[line['checkpoint']], follow.split_line(line['text'])
    key = keys[line['key']]
    assert name.split('-')[0] == line['key'] and (key_name, identifier) == key[:2], name
    assert shared.ml_dsa_verifies(key, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload), name
    times[name] = int.from_bytes(payload[:8], 'big')
    assert times[name] == int(line['timestamp']) > 0, name
for name, item in vector['signatures'].items():
    target, start, end = checkpoints[item['checkpoint']], int(item['start']), int(item['end'])
    node = follow.range_hash(target['tree'], start, end)
    assert item['key'] == name and shared.ml_dsa_verifies(keys[name], target['origin'], end, node, bytes(8) + shared.strict_base64(item['base64']), start), name
key_of = lambda line: vector['lines'][line]['key']


class Refused(Exception):
    pass


class Model:
    """`limit(site, given, place, count, other)` gives the limit that is used at a site. `other` is the value of
    `maxAge` there. A sum at a site in `rounded` is made with JavaScript numbers."""

    def __init__(self, limit=lambda site, given, place, count, other: given, rounded=()):
        self.changed, self.rounded = limit, rounded

    def limit(self, site, given, place=0, count=1, other=None):
        return self.changed(site, given, place, count, other)

    def future(self, line, at, skew, site):
        return times[line] > (int(float(at + skew)) if site in self.rounded else at + skew)

    def log_refused(self, lines, names, at, skew):
        """A line of an admitted log key with a time in the future refuses the note."""
        refused = False
        for place, name in enumerate(names):
            for index, line in enumerate(lines):
                if key_of(line) == name:
                    used = self.limit('log line', self.limit('log key', skew, place, len(names)), index, len(lines))
                    refused = refused or self.future(line, at, used, 'log signature')
        return refused

    def policy(self, base, lines, at, skew, age=None):
        """The code of the policy result, the witnesses that count and the others."""
        needed = 1 if 'group g any w1 w2 w3' in base['policy'] else 3
        for place, name in enumerate(LOGS):
            if self.log_refused(lines, [name], at, self.limit('policy log', skew, place, 3, age)):
                return 'TLOG_POLICY_LOG_SIGNATURE', [], []
        counted, others = [], []
        for place, name in enumerate(WITNESSES):
            for line in (line for line in lines if key_of(line) == name):
                oldest = self.limit('policy age', age, place, 3)
                if self.future(line, at, self.limit('policy witness', skew, place, 3, age), 'policy'):
                    others.append([name, 'FUTURE'])
                elif oldest is not None and at - times[line] > oldest:
                    others.append([name, 'STALE'])
                else:
                    counted.append(name)
        return 'MET' if len(counted) >= needed else 'TLOG_POLICY_QUORUM_NOT_MET', counted, others

    def own_line(self, lines, name, at, skew, age):
        """What a monitor finds for the line of the witness that serves the note."""
        line, = (line for line in lines if key_of(line) == name)
        if self.future(line, at, skew, 'monitor'):
            return 'MONITOR_WITNESS_TIME'
        return 'MONITOR_STALE' if age is not None and at - times[line] > age else 'VALID'

    def result(self, case):
        base = vector['bases'][case['base']]
        try:
            return getattr(self, base['function'])(base, case['at'], case['maxFutureSkew'] if 'maxFutureSkew' in case else 30, case.get('maxAge'))
        except Refused as refused:
            return {'expected': str(refused)}

    def verifyCheckpointPolicy(self, base, at, skew, age):
        code, counted, others = self.policy(base, base['lines'], at, skew, age)
        return {'expected': code, **({'counted': counted, 'notCounted': others} if code == 'MET' else {})}

    def getMonitorCheckpoint(self, base, at, skew, age):
        if self.log_refused(base['lines'], LOGS, at, self.limit('monitor log', skew, other=age)):
            return {'expected': 'MONITOR_LOG_SIGNATURE'}
        code = self.own_line(base['lines'], 'w1', at, self.limit('monitor witness', skew, other=age), age)
        return {'expected': 'HTTP_200' if code == 'VALID' else code}

    def compareCheckpoints(self, base, at, skew, age):
        # Both notes have the same size and root.
        return {'expected': 'SAME', 'stored': self.policy(base, base['stored'], at, self.limit('compare stored', skew, other=age))[0],
                'received': self.policy(base, base['received'], at, self.limit('compare received', skew, other=age), age)[0]}

    def collectSubtreeSignatures(self, base, at, skew, age):
        codes = []
        for place, name in enumerate(WITNESSES):
            line, = (line for line in base['lines'] if key_of(line) == name)
            codes.append('CHECKPOINT_FUTURE' if self.future(line, at, self.limit('subtree witness', skew, place, 3), 'sign-subtree') else 'SIGNED')
        return {'expected': 'COLLECTED', 'requests': codes.count('SIGNED'), 'witnesses': codes, 'quorumMet': codes == ['SIGNED'] * 3}

    def collectWitnessLines(self, base, at, skew, age):
        lines, reports, groups = list(base['lines']), {}, {}
        address = {words[1]: words[3].removeprefix('<url:').removesuffix('>') for words in map(str.split, base['policy']) if words[0] == 'witness'}
        for place, name in enumerate(WITNESSES):
            held = [line for line in lines if key_of(line) == name]
            if held and not self.future(held[0], at, self.limit('held line', skew, place, 3), 'held'):
                reports[name] = 'KEPT'
            else:
                groups.setdefault(address[name], []).append(name)
        received = {}
        for server, members in groups.items():
            for place, name in enumerate(members):
                line, = (line for line in base['replies'][server] if key_of(line) == name)
                used = self.limit('received line', self.limit('key at an address', skew, place, len(members)), WITNESSES.index(name), 3)
                reports[name] = 'ADD_CHECKPOINT_RESPONSE_TIME' if self.future(line, at, used, 'add-checkpoint') else 'ADDED'
                if reports[name] == 'ADDED':
                    received[name] = line
        # A new line takes the place of the one of its key, or follows the others in policy order.
        lines = [received.pop(key_of(line), line) for line in lines] + [received[name] for name in WITNESSES if name in received]
        met = self.policy(base, lines, at, skew)[0] == 'MET'
        return {'expected': 'QUORUM_MET' if met else 'QUORUM_NOT_MET', 'requests': len(groups), 'witnesses': [reports[name] for name in WITNESSES], 'final': lines}

    def compareWitnessViews(self, base, at, skew, age):
        codes = []
        for place, name in enumerate(WITNESSES):
            lines = base['views'][name]
            refused = self.log_refused(lines, LOGS, at, self.limit('view log', skew, place, 3, age))
            codes.append('MONITOR_LOG_SIGNATURE' if refused else
                         self.own_line(lines, name, at, self.limit('view witness', skew, place, 3, age), self.limit('view age', age, place, 3)))
        if codes != ['VALID'] * 3:
            return {'expected': 'INCOMPLETE', 'witnesses': codes, 'newest': None}
        # The first source of the largest tree is the newest one. `maxAge` does not apply to the stored note.
        kept = vector['lines'][base['stored'][0]]['checkpoint'] == 'main'
        code = self.policy(base, base['stored'] if kept else base['views']['w1'], at, self.limit('newest view', skew, other=age), None if kept else age)[0]
        return {'expected': 'CONSISTENT', 'witnesses': codes, 'newest': {'source': 'stored' if kept else 'w1', 'policy': code}}

    def publishCheckpoint(self, base, at, skew, age):
        new, stored = base['lines'], base['stored']

        def met(lines, used):
            code = self.policy(base, lines, at, used)[0]
            if code == 'TLOG_POLICY_LOG_SIGNATURE':
                raise Refused(code)
            return code == 'MET'

        reads = replaces = 0
        try:
            met(new, skew)
            for attempt in range(4):
                reads, used = reads + 1, self.limit('attempt', skew, attempt, 4)
                final, good = new, met(new, self.limit('received note', used))
                if stored is not None:
                    try:
                        before = met(stored, self.limit('stored note', used))
                    except Refused:
                        raise Refused('TLOG_PUBLISH_STORED') from None
                    final = []
                    for place, name in enumerate(LOGS + WITNESSES):
                        early, late = sorted((line for line in stored + new if key_of(line) == name), key=times.get)
                        allowed = self.limit('joined log' if place < 3 else 'joined witness', self.limit('join', used), place % 3, 3)
                        final.append(early if self.future(late, at, allowed, 'join') else late)
                    good = met(final, self.limit('joined note', used))
                    # A note that satisfies the policy is kept, unless the other one does so when time passes.
                    later = lambda lines: self.policy(base, lines, MAX, 0)[0] == 'MET'
                    if not good and (before or later(stored)) and not later(final):
                        return {'expected': 'KEPT', 'quorumMet': before, 'reads': reads, 'replaces': replaces, 'final': stored}
                    assert final != stored
                replaces += 1
                if replaces > base.get('conflicts', 0):
                    return {'expected': 'PUBLISHED', 'quorumMet': good, 'reads': reads, 'replaces': replaces, 'final': final}
        except Refused as refused:
            return {'expected': str(refused), 'reads': reads, 'replaces': replaces, 'final': stored}

    def processSignSubtree(self, base, at, skew, age):
        good = not self.future(base['line'], at, skew, 'sign-subtree')
        status = 200 if good else 403
        return {'expected': f'HTTP_{status}', 'status': {'text': status, 'bytes': status}, 'calls': {'text': int(good), 'bytes': int(good)}}

    def postSignSubtree(self, base, at, skew, age):
        good = not self.future(base['line'], at, skew, 'sign-subtree')
        return {'expected': 'SIGNED' if good else 'CHECKPOINT_FUTURE', 'requests': int(good)}

    def postAddCheckpoint(self, base, at, skew, age):
        return {'expected': 'ADD_CHECKPOINT_RESPONSE_TIME' if self.future(base['reply'], at, skew, 'add-checkpoint') else 'HTTP_200', 'requests': 1}


SETTINGS = ('id', 'base', 'at', 'maxFutureSkew', 'maxAge')
cases = {case['id'].removeprefix(PREFIX): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) == 128
right = {name: Model().result(case) for name, case in cases.items()}
for name, case in cases.items():
    assert right[name] == {field: value for field, value in case.items() if field not in SETTINGS}, (name, right[name])


def target_of(base):
    """The one line that is not of the usual time."""
    def lines(value):
        return [value] if isinstance(value, str) and value in times else [line for part in (value.values() if isinstance(value, dict) else value) for line in lines(part)] if isinstance(value, (dict, list)) else []
    found = {line for line in lines(base) if not line.endswith(('-now', '-small'))}
    assert len(found) == 1, base
    return found.pop()


# Each target is exactly at its limit or one second after it.
for name, case in cases.items():
    time, after = times[target_of(vector['bases'][case['base']])], name.endswith('-after')
    if '-age-' in name.replace('with-age', ''):
        assert case['at'] - time - case['maxAge'] == after and 'maxFutureSkew' not in case, name
    else:
        assert time - case['at'] - case['maxFutureSkew'] == after and case.get('maxAge', 3600) == 3600, name


def changed(limit=None, rounded=()):
    model = Model(limit, rounded) if limit else Model(rounded=rounded)
    return {name for name, case in cases.items() if model.result(case) != right[name]}


def places(*bases, kinds=('skew-29-after', 'skew-31-at')):
    return {f'{base}-{kind}' for base in bases for kind in kinds}


# With the limit at one place of a list only, every line at another place changes its two cases.
LISTS = {'policy log': ('policy-log{}', 'skew'), 'policy witness': ('policy-w{}', 'skew'), 'policy age': ('policy-old-w{}', 'age'), 'log key': ('monitor-log{}', 'skew'),
         'subtree witness': ('collect-subtree-w{}', 'skew'), 'key at an address': ('collect-lines-one-address-w{}', 'skew'), 'received line': ('collect-lines-three-addresses-w{}', 'skew'),
         'held line': ('collect-lines-held-w{}', 'skew'), 'view log': ('views-log-line-from-w{}', 'skew'), 'view witness': ('views-line-of-w{}', 'skew'), 'view age': ('views-old-line-of-w{}', 'age'),
         'joined witness': ('publish-join-w{}', 'skew')}
for site, (base, kind) in LISTS.items():
    skew = kind == 'skew'
    for only in range(3):
        for other in ((30,) if skew else (86400, None)):
            found = changed(lambda at, given, place, count, age: other if at == site and place != only and count == 3 and given is not None else given)
            kinds = ('skew-29-after', 'skew-31-at') if skew else ('age-86399-after', 'age-86401-at') if other else ('age-86399-after',)
            wanted = [base.format(place + 1) for place in range(3) if place != only]
            assert places(*wanted, kinds=kinds) <= found and not places(base.format(only + 1), kinds=kinds) & found, (site, only, sorted(found))
# A log line after the limit refuses the note before the join, so only one side is left there.
for only in range(3):
    # The stored note has a late line of the first key in one base.
    wanted = {f'publish-join-log{place + 1}-skew-31-at' for place in range(3) if place != only} | ({'publish-stored-log1-skew-31-at'} if only else set())
    assert changed(lambda at, given, place, count, age: 30 if at == 'joined log' and place != only else given) == wanted, only
for wrong in (lambda place: place > 0, lambda place: place == 3):
    found = changed(lambda at, given, place, count, age: 30 if at == 'attempt' and wrong(place) else given)
    three = places('publish-after-3-conflicts-w1') | {'publish-after-3-conflicts-log1-skew-31-at'}
    assert found == (three if not wrong(1) else three | {name.replace('3-conflicts', '1-conflict') for name in three}), sorted(found)
assert changed(lambda at, given, place, count, age: 30 if at == 'stored note' else given) == places('publish-stored-log1')
# The skew is lost beside maxAge.
WITH_AGE = {'policy log': ['policy-log1', 'compare-received-log1'], 'policy witness': ['policy-w1', 'compare-received-w1', 'views-newest-from-w1'], 'monitor log': ['monitor-log1'], 'monitor witness': ['monitor-w1'],
            'compare stored': ['compare-stored-log1', 'compare-stored-w1'], 'compare received': ['compare-received-log1', 'compare-received-w1'], 'view log': ['views-log-line-from-w1'],
            'view witness': ['views-line-of-w1'], 'newest view': ['views-newest-from-w1']}
for site, bases in WITH_AGE.items():
    assert changed(lambda at, given, place, count, age: 30 if at == site and age is not None else given) == places(*bases, kinds=('skew-with-age-29-after', 'skew-with-age-31-at')), site
# A rounded sum changes both sides.
for site, bases in {'log signature': ['monitor-log1', 'policy-log1'], 'monitor': ['monitor-w1'], 'sign-subtree': ['sign-subtree', 'post-sign-subtree'], 'add-checkpoint': ['post-add-checkpoint'],
                    'held': ['collect-lines-held-w1'], 'join': ['publish-join-w1'], 'policy': ['policy-w1']}.items():
    found = {f'{base}-{end}' for base in bases for end in ('edge-sum-2-at', 'beyond-sum-4-after')}
    # The policy is applied again to the lines that were kept or joined.
    assert changed(rounded=(site,)) == found | ({'collect-lines-held-w1-edge-sum-2-at', 'publish-join-w1-edge-sum-2-at'} if site == 'policy' else set()), site
print('time-limits-each-line vectors verified:', len(cases), 'cases,', len(vector['bases']), 'bases,', len(times), 'signed lines')
