#!/usr/bin/env python3
"""Independently check vectors/time-limits.json.

Reads the time of each line from its text, verifies the line, and derives the result of each
call from the two rules of the draft: a line is in the future if its time is later than `at`
plus `maxFutureSkew`, which is 30 seconds if it is not given, and it is old if `at` minus its
time is more than `maxAge`, which has no default. Red controls use a fixed limit at one place
and must change exactly the cases listed for that place.
"""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
vector = json.loads((root / 'vectors/time-limits.json').read_bytes())
sources = {}
for path, digest in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest, path
    sources[path] = json.loads(data)
collect, previous, published, views = sources.values()
subtrees = {part: {**collect[part], **previous.get(part, {})} for part in ('checkpoints', 'keys', 'lines', 'signatures')}
DAY, DASH = 86400, '\u2014'
PREFIX44 = '30820532300b06096086480165030403110382052100'
FUNCTIONS = {'processSignSubtree': subtrees, 'postSignSubtree': subtrees, 'collectSubtreeSignatures': subtrees, 'publishCheckpoint': published}


def source_of(base):
    return FUNCTIONS.get(base['function'], views)


def lines_of(value):
    """The names of all lines in a base."""
    if isinstance(value, dict):
        return [name for key, item in value.items() for name in ([item] if key in ('line', 'reply') else item if key == 'lines' else lines_of(item))]
    return []


def time_of(source, name):
    """The time in a line. Each line is verified once, under its key and over its checkpoint."""
    line = source['lines'][name]
    if name not in source.setdefault('times', {}):
        key, target = source['keys'][line['key']], source['checkpoints'][line['checkpoint']]
        dash, key_name, data = line['text'].rstrip('\n').split(' ')
        payload = base64.b64decode(data, validate=True)[4:]
        small = key['spkiHex'].startswith(PREFIX44)
        raw = bytes.fromhex(key['spkiHex'][len(PREFIX44 if small else shared.SPKI87.hex()):])
        identity = (key['name'], None, 'ml-dsa-44' if small else 'ml-dsa-87', raw)
        assert dash == DASH and key_name == key['name']
        assert shared.ml_dsa_verifies(identity, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload), name
        source['times'][name] = int.from_bytes(payload[:8], 'big')
        assert source['times'][name] == int(line['timestamp']) > 0, name
    return source['times'][name]


class Call:
    """One call. `place`, `field` and `value` replace a limit at one place of the code."""

    def __init__(self, case, place=None, field=None, value=None):
        self.case, self.base, self.changed = case, vector['bases'][case['base']], (place, field, value)
        self.source = source_of(self.base)
        self.key = lambda name: self.source['lines'][name]['key']

    def limit(self, field, places):
        place, changed, value = self.changed
        return value if changed == field and place in places else self.case.get(field)

    def future(self, name, *places):
        given = self.limit('maxFutureSkew', places)
        return time_of(self.source, name) > self.case['at'] + (30 if given is None else given)

    def old(self, name, *places):
        given = self.limit('maxAge', places)
        return given is not None and self.case['at'] - time_of(self.source, name) > given

    def policy(self, lines, *places, ages=True):
        """A policy with one log and the witnesses of its group. Returns the code, the counted ones and the others."""
        text = self.base['policy']
        listed = [line.split()[1] for line in text if line.startswith('witness ')]
        needed = len(listed) if any(line.startswith('group g all ') for line in text) else 1
        if any(self.future(name, 'policy log line', *places) for name in lines if self.key(name) == 'log'):
            return 'TLOG_POLICY_LOG_SIGNATURE', None, None
        counted, others = [], []
        for witness in listed:
            for name in (name for name in lines if self.key(name) == witness):
                reason = 'FUTURE' if self.future(name, 'policy witness line', *places) else 'STALE' if ages and self.old(name, 'policy witness line', *places) else None
                others.append([witness, reason]) if reason else counted.append(witness)
        return 'MET' if len(counted) >= needed else 'TLOG_POLICY_QUORUM_NOT_MET', counted, others

    def request(self, name, *places):
        """The sign-subtree client checks the line before the request and again with the response."""
        if self.future(name, 'client', *places):
            return 'CHECKPOINT_FUTURE', 0
        return 'CHECKPOINT_FUTURE' if self.future(name, 'client', 'client response', *places) else 'SIGNED', 1

    def monitored(self, lines, witness, *places):
        """The two time checks of a checkpoint that a witness serves."""
        log, own = places
        if any(self.future(name, log) for name in lines if self.key(name) == 'log'):
            return 'MONITOR_LOG_SIGNATURE'
        name, = (name for name in lines if self.key(name) == witness)
        return 'MONITOR_WITNESS_TIME' if self.future(name, own) else 'MONITOR_STALE' if self.old(name, own) else 'VALID'

    def result(self):
        return getattr(self, self.base['function'])(self.base)

    def processSignSubtree(self, base):
        key, status, calls = self.key(base['line']), {}, {}
        assert key in (base['key'], base['previous'])
        for entry in ('text', 'bytes'):
            refused = self.future(base['line'], 'service current key' if key == base['key'] else 'service previous key', *(['service bytes'] if entry == 'bytes' else []))
            status[entry] = 403 if refused else 200
            calls[entry] = [int(not refused and key == base[role]) for role in ('key', 'previous')]
        return {'expected': f"HTTP_{status['text']}" if status['text'] == status['bytes'] else 'ENTRIES_DIFFER', 'status': status, 'calls': calls}

    def postSignSubtree(self, base):
        return dict(zip(('expected', 'requests'), self.request(base['line'])))

    def collectSubtreeSignatures(self, base):
        log, *others = base['note']['lines']
        if self.future(log, 'collection log line'):
            return {'expected': 'SUBTREE_COLLECT_LOG_SIGNATURE', 'requests': 0, 'tileReads': 0}
        answers = [self.request(name, 'collection witness line') for name in others]
        codes = [code for code, _ in answers]
        return {'expected': 'COLLECTED', 'requests': sum(count for _, count in answers), 'tileReads': 1, 'witnesses': codes, 'quorumMet': set(codes) == {'SIGNED'}}

    def getMonitorCheckpoint(self, base):
        code = self.monitored(base['note']['lines'], 'w1', 'monitor log line', 'monitor witness line')
        return {'expected': 'HTTP_200' if code == 'VALID' else code}

    def verifyCheckpointPolicy(self, base):
        code, counted, others = self.policy(base['note']['lines'])
        return {'expected': code, **({'counted': counted, 'notCounted': others} if code == 'MET' else {})}

    def compareCheckpoints(self, base):
        # The tree a5 has another record 1, and n3 and n5 are one log. The comparison itself has no time.
        stored, received = base['stored'], base['received']
        fork = 'a5' in (stored['checkpoint'], received['checkpoint'])
        verdict = 'INCONSISTENT' if fork else 'NEWER' if stored['checkpoint'] == 'n3' else 'OLDER'
        return {'expected': verdict, 'stored': self.policy(stored['lines'], 'stored checkpoint', ages=False)[0], 'received': self.policy(received['lines'], 'received checkpoint')[0]}

    def postAddCheckpoint(self, base):
        return {'expected': 'ADD_CHECKPOINT_RESPONSE_TIME' if self.future(base['reply'], 'add-checkpoint response') else 'HTTP_200', 'requests': 1}

    def collectWitnessLines(self, base):
        lines = list(base['note']['lines'])
        if self.policy(lines, 'lines at the start', ages=False)[0] == 'TLOG_POLICY_LOG_SIGNATURE':
            return {'expected': 'TLOG_POLICY_LOG_SIGNATURE', 'requests': 0}
        asked = len(lines) == 1 or self.future(lines[1], 'held line')
        sent = {'requests': int(asked), **({'logLinesSent': int(not self.future(lines[0], 'log lines of a request'))} if asked else {})}
        report = 'KEPT' if not asked else 'ADD_CHECKPOINT_RESPONSE_TIME' if self.future(base['reply'], 'received line') else 'ADDED'
        if report == 'ADDED':
            lines[1:] = [base['reply']]
        code = self.policy(lines, 'lines at the end', ages=False)[0]
        if code == 'TLOG_POLICY_LOG_SIGNATURE':
            return {'expected': code, **sent}
        return {'expected': 'QUORUM_MET' if code == 'MET' else 'QUORUM_NOT_MET', **sent, 'witness': report, 'final': lines}

    def publishCheckpoint(self, base):
        lines, stored = base['note']['lines'], base['stored'] and base['stored']['lines']
        for reads, place in enumerate(('publication start', 'publication')):
            if self.policy(lines, place, ages=False)[0] == 'TLOG_POLICY_LOG_SIGNATURE':
                return {'expected': 'TLOG_POLICY_LOG_SIGNATURE', 'reads': reads, 'writes': 0, 'final': stored}
        final = lines
        if stored:
            assert [stored[0], stored[2]] == [lines[0], lines[2]]
            early, late = sorted((stored[1], lines[1]), key=lambda name: time_of(self.source, name))
            final = [lines[0], early if self.future(late, 'publication', 'publication merge') else late, lines[2]]
        met = self.policy(final, 'publication', ages=False)[0] == 'MET'
        return {'expected': 'PUBLISHED', 'quorumMet': met, 'reads': 1, 'writes': int(final != stored), 'final': final}

    def compareWitnessViews(self, base):
        code = self.monitored(base['view']['lines'], base['ask'], 'view log line', 'view witness line')
        fork = base['view']['checkpoint'] == 'a5'
        result, newest = 'INCONSISTENT' if fork else 'CONSISTENT' if code == 'VALID' else 'INCOMPLETE', None
        if result == 'CONSISTENT':
            kept = base['stored']['checkpoint'] == 'n5'
            newest = {'source': 'stored' if kept else base['ask'],
                      'policy': self.policy((base['stored'] if kept else base['view'])['lines'], 'newest view', ages=not kept)[0]}
        return {'expected': result, 'witness': code, 'newest': newest}


SETTINGS = ('id', 'base', 'at', 'maxFutureSkew', 'maxAge')
assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 257
seen = {}
for case in vector['cases']:
    base = vector['bases'][case['base']]
    outcome = Call(case).result()
    assert outcome == {name: value for name, value in case.items() if name not in SETTINGS}, (case['id'], outcome)
    # The target of the base is exactly at the limit or one second after it.
    time = time_of(source_of(base), base['target'])
    limit, place = case['id'].removeprefix(f"time-limits-{case['base']}-").split('-', 1)[0], case['id'].endswith('-after')
    if limit == 'skew':
        assert 'maxAge' not in case and time - case['at'] - case.get('maxFutureSkew', 30) == place, case['id']
        assert all(time_of(source_of(base), name) <= time or name == 'w1-three-far-future' for name in lines_of(base))
    elif 'maxAge' in case:
        assert case['at'] - time - case['maxAge'] == place and case['maxFutureSkew'] == 7200, case['id']
    else:
        assert case['at'] - time == 30 * DAY and case['maxFutureSkew'] == 7200, case['id']
    seen.setdefault((case['base'], limit), []).append((case.get('maxFutureSkew'), case.get('maxAge'), place))
for (_, limit), group in seen.items():
    values = (0, 29, 31, None) if limit == 'skew' else (0, DAY - 1, DAY + 1)
    expected = [(value, None, late) if limit == 'skew' else (7200, value, late) for value in values for late in (False, True)]
    assert sorted(group, key=str) == sorted(expected + ([] if limit == 'skew' else [(7200, None, False)]), key=str)


def changed(place, field, value):
    kind = 'skew' if field == 'maxFutureSkew' else 'age'
    return {(case['base'], case['id'].removeprefix(f"time-limits-{case['base']}-{kind}-")) for case in vector['cases']
            if f"-{kind}-" in case['id'] and Call(case, place, field, value).result() != Call(case).result()}


# The bases that each place decides. A limit of 30 seconds there changes the cases with a
# limit of 0 and 29 one second after it, and the case with a limit of 31 at it.
sign, compare, lines, publish, look = 'sign-subtree-', 'compare-', 'collect-lines-', 'publish-', 'views-'
later = publish + 'later-line-of-one-key'
SKEW = {
    'service current key': [sign + 'mldsa87-current-key', sign + 'mldsa87-current-key-after-mldsa44'],
    'service previous key': [sign + 'mldsa87-previous-key', sign + 'mldsa44-previous-key'],
    'service bytes': [sign + name for name in ('mldsa87-current-key', 'mldsa87-current-key-after-mldsa44', 'mldsa87-previous-key', 'mldsa44-previous-key')],
    'client': ['post-sign-subtree-mldsa87', 'post-sign-subtree-mldsa44', 'collect-subtree-witness-line'],
    'collection log line': ['collect-subtree-log-line'],
    'collection witness line': ['collect-subtree-witness-line'],
    'monitor log line': ['monitor-log-line'],
    'monitor witness line': ['monitor-witness-line'],
    'stored checkpoint': [compare + 'stored-log-line', compare + 'stored-witness-line'],
    'received checkpoint': [compare + 'received-log-line', compare + 'received-witness-line'],
    'add-checkpoint response': ['post-add-checkpoint-response-line'],
    'lines at the start': [lines + 'log-line'],
    'held line': [lines + 'held-line'],
    'received line': [lines + 'received-line'],
    'publication start': [publish + 'log-line'],
    'publication merge': [later],
    'view log line': [look + 'log-line'],
    'view witness line': [look + 'line-of-the-witness'],
}
both = {'0-after', '29-after', '31-at'}
for place, bases in SKEW.items():
    assert changed(place, 'maxFutureSkew', 30) == {(base, name) for base in bases for name in both}, place
# An earlier check of the same line hides the other cases at these places.
for place, bases in {'client response': SKEW['client'], 'log lines of a request': [lines + 'log-line'],
                     'lines at the end': [lines + 'log-line', lines + 'received-line', lines + 'held-line']}.items():
    assert changed(place, 'maxFutureSkew', 30) == {(base, '31-at') for base in bases}, place
assert changed('newest view', 'maxFutureSkew', 30) == {(look + 'line-of-another-witness', name) for name in both} | {(look + 'line-of-the-witness', '31-at')}
assert changed('publication', 'maxFutureSkew', 30) == {(publish + 'log-line', '31-at'), *((later, name) for name in both), *((publish + 'earlier-line-of-one-key', name) for name in both)}
none = 'none-after-30-days'
other, own, kept = look + 'old-line-of-another-witness', look + 'old-line-of-the-witness', look + 'old-line-in-the-stored-checkpoint'
# After 30 days every line is older than one day, so these bases change there although
# their target is not checked at this place.
for place, base, more in (('monitor witness line', 'monitor-old-witness-line', []), ('received checkpoint', compare + 'received-old-witness-line', [compare + 'stored-old-witness-line']),
                          ('view witness line', own, [other, kept])):
    # One day in place of the limit, and no limit.
    assert changed(place, 'maxAge', DAY) == {(base, name) for name in ('0-after', '86399-after', '86401-at', none)} | {(name, none) for name in more}, place
    assert changed(place, 'maxAge', None) == {(base, name) for name in ('0-after', '86399-after', '86401-after')}, place
assert changed('newest view', 'maxAge', DAY) == {(other, name) for name in ('0-after', '86399-after', '86401-at', none)} | {(own, '86401-at'), (own, none)}
assert changed('newest view', 'maxAge', None) == {(other, name) for name in ('0-after', '86399-after', '86401-after')}
print('time-limits vectors verified:', len(vector['cases']), 'cases,', len(vector['bases']), 'bases,', sum(len(source.get('times', {})) for source in (subtrees, published, views)), 'signed lines')
