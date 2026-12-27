#!/usr/bin/env python3
"""Independently check vectors/ed25519-small-order.json.

A point has small order if 8 times the point is the identity. This reader computes that and
has no list of points. It makes each key and signature again from the public scalars, checks
the equation without the factor 8, and derives the results of the entries and of the repair
from the rules of the draft. Each red control drops one rule and must change the named cases.
"""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed)
raw_file = (root / 'vectors/ed25519-small-order.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
P, L, IDENTITY = ed.P, ed.L, (0, 1, 1, 0)


def affine(point):
    x, y, z, _ = point
    inverse = pow(z, P - 2, P)
    return x * inverse % P, y * inverse % P


def encode(point):
    x, y = affine(point)
    return (y | (x & 1) << 255).to_bytes(32, 'little')


def decode(data):
    """The point that the bytes name. y is reduced, and the sign of x = 0 has no meaning."""
    number = int.from_bytes(data, 'little')
    y, sign = (number & (1 << 255) - 1) % P, number >> 255
    x = ed._recover_x(y, 0)
    assert x is not None
    x = (P - x) % P if x & 1 != sign else x
    return x, y, 1, x * y % P


def small(point):
    return affine(ed._mul(8, point)) == (0, 1)


# L times the point with y = 3 has order 8, and its multiples are the eight points.
EIGHT = ed._mul(L, decode((3).to_bytes(32, 'little')))
assert small(EIGHT) and affine(ed._mul(4, EIGHT)) != (0, 1)
POINTS = {affine(ed._mul(k, EIGHT)) for k in range(8)}
assert len(POINTS) == 8 and len({y for _, y in POINTS}) == 5


def scalar(label):
    return 0 if label is None else int.from_bytes(hashlib.sha512(label.encode()).digest(), 'little') % L


def data_of(value):
    if 'hex' in value:
        return bytes.fromhex(value['hex'])
    return encode(ed._add(ed._mul(scalar(value.get('label')), ed.G), ed._mul(value['torsion'], EIGHT)))


def body_of(n):
    tree = base64.b64encode(hashlib.sha256(f'small-order {n}'.encode()).digest()).decode()
    return f"{vector['origin']}\n1\n{tree}\n".encode()


def signature_facts(case):
    """Whether the equation holds without and with the factor 8, for the signature of the case."""
    key, r = data_of(case['key']), data_of(case['R'])
    k = int.from_bytes(hashlib.sha512(r + key + body_of(case['n'])).digest(), 'little') % L
    s = (scalar(case['R'].get('label')) + k * scalar(case['key'].get('label'))) % L
    if case.get('changed'):
        s ^= 1
    assert s < L
    left, right = ed._mul(s, ed.G), ed._add(decode(r), ed._mul(k, decode(key)))
    return affine(left) == affine(right), affine(ed._mul(8, left)) == affine(ed._mul(8, right)), decode(r)


def key_case(case, drop):
    point = decode(data_of(case['key']))
    refused = small(point) and drop != 'key' or drop == 'mixed order admitted' and affine(ed._mul(L, point)) != (0, 1)
    if refused:
        policy = 'ADD_CHECKPOINT_POLICY'
        return 'REFUSED', {'parseVerifierKey': 'VERIFIER_KEY', 'parseTlogPolicy': 'VERIFIER_KEY', 'snapshotEd25519LogKey': 'MONITOR_POLICY',
                           'processAddCheckpoint': policy, 'getMonitorCheckpoint': 'MONITOR_POLICY', 'requests': 0,
                           'logSignatureStatus': policy, 'logSignatureStatusWithoutLine': policy, 'checkWitnessState': 'WITNESS_RESTORE_SETTINGS',
                           'checkWitnessStateWithoutWitnessLine': 'WITNESS_RESTORE_NOTE MONITOR_WITNESS_SIGNATURE'}
    if not small(point):
        assert signature_facts({**case, 'R': {'label': 'small-order nonce', 'torsion': 0}})[0]
    return 'ADMITTED', {'parseVerifierKey': 'ed25519', 'parseTlogPolicy': 'PARSED', 'snapshotEd25519LogKey': 'ed25519',
                        'processAddCheckpoint': 200, 'getMonitorCheckpoint': 200, 'requests': 1, 'logSignatureStatus': 'verified',
                        'logSignatureStatusWithoutLine': 'none', 'checkWitnessState': 'BEHIND',
                        'checkWitnessStateWithoutWitnessLine': 'WITNESS_RESTORE_NOTE MONITOR_WITNESS_SIGNATURE'}


def signature_case(case, drop):
    plain, with_factor, r = signature_facts(case)
    holds = with_factor if drop == 'equation without the factor 8' else plain
    good = holds and (drop == 'R' or not small(r)) and not (drop == 'mixed order admitted' and affine(ed._mul(L, r)) != (0, 1))
    return ('VERIFIED', {'logSignatureStatus': 'verified', 'compareCheckpoints': 'SAME'}) if good else \
        ('INVALID', {'logSignatureStatus': 'invalid', 'compareCheckpoints': 'CHECKPOINT_FOLLOW_LOG_SIGNATURE'})


# One invalid line of an admitted key refuses the checkpoint at these entries.
EVERY_LINE = {
    'logSignatureStatus': ('verified', 'invalid'), 'processAddCheckpoint': ('200', '403'), 'processAddCheckpointBytes': ('200', '403'),
    'commitAddCheckpoint': ('200', '403'), 'commitThenSign': ('200', '403'), 'getMonitorCheckpoint': ('200', 'MONITOR_LOG_SIGNATURE'),
    'verifyCheckpointPolicy': ('ACCEPTED', 'TLOG_POLICY_LOG_SIGNATURE'), 'verifyTlogProof': ('ACCEPTED', 'TLOG_POLICY_LOG_SIGNATURE'),
    'collectWitnessLines': ('ACCEPTED', 'TLOG_POLICY_LOG_SIGNATURE'), 'publishCheckpointGiven': ('true', 'TLOG_POLICY_LOG_SIGNATURE'),
    'publishCheckpointStored': ('true', 'TLOG_PUBLISH_STORED'), 'collectSubtreeSignatures': ('ACCEPTED', 'SUBTREE_COLLECT_LOG_SIGNATURE'),
}
# One valid line of an admitted key is enough at these.
ONE_LINE = {
    'compareCheckpoints': ('INCONSISTENT', 'CHECKPOINT_FOLLOW_LOG_SIGNATURE'), 'verifyInconsistency': ('ACCEPTED', 'CHECKPOINT_FOLLOW_LOG_SIGNATURE'),
    'compareWitnessViewsStored': ('INCONSISTENT', 'CHECKPOINT_FOLLOW_LOG_SIGNATURE'),
    'checkLogState': ('CURRENT', 'TLOG_RESTORE_NOTE CHECKPOINT_FOLLOW_LOG_SIGNATURE'),
}


def valid(line, drop):
    return line in ('good', 'mlDsa', 'witness', 'secondWitness') or line == 'smallR' and drop == 'R'


def entry_case(case, drop):
    entry, lines = case['entry'], case['lines']
    every, some = all(valid(line, drop) for line in lines), any(valid(line, drop) for line in lines)
    if entry in EVERY_LINE:
        return EVERY_LINE[entry][not every]
    if entry in ONE_LINE:
        return ONE_LINE[entry][not some]
    if entry == 'witnessFaults':
        # The line of a witness covers the tree, so the log lines are not looked at.
        return 'INCONSISTENT_TREES'
    if entry == 'compareWitnessViewsServed':
        # One valid line lets the view take part. Every line has to verify for the result VALID.
        report = 'VALID' if every else 'MONITOR_LOG_SIGNATURE'
        return f"{report} {'3 other, INCONSISTENT' if some else 'without size, INCOMPLETE'}"
    assert entry in ('checkWitnessState', 'checkWitnessStateOlderRecord')
    kept = '+'.join([line for line in lines if valid(line, drop)] + ['witness']) if some else 'null'
    return f"BEHIND 5 large, next 5 large {vector['at']} {kept}"


class Refused(Exception):
    pass


class Log:
    """The published checkpoint of a log. A note is (size, tree, extension lines, lines)."""

    def __init__(self, stored, quorum=None, drop=None):
        self.stored, self.quorum, self.drop, self.writes = stored, quorum, drop, 0

    def met(self, note):
        wanted = {None: None, 'w': {'witness'}, 'either': {'witness', 'secondWitness'}}[self.quorum]
        return wanted is None or bool(wanted & set(note[3]))

    def usable(self, note):
        logs = [line for line in note[3] if line in ('smallR', 'changedBit', 'good') or line in ('mlDsa', 'changedMlDsaBit') and not note[2]]
        return bool(logs) and all(valid(line, self.drop) for line in note[3])

    def replace(self, previous, note):
        if self.stored != previous:
            return False
        self.stored, self.writes = note, self.writes + 1
        return True

    def publish(self, note):
        assert self.usable(note)
        old, new = self.stored, note
        if old == 'unreadable' or not self.usable(old):
            return 'TLOG_PUBLISH_STORED'
        published = note[0] >= old[0]
        if published and note[0] == old[0]:
            assert note[1:3] == old[1:3]
            order = ['smallR', 'good', 'mlDsa', 'witness', 'secondWitness']
            new = (*note[:3], tuple(sorted({*old[3], *note[3]}, key=order.index)))
        if published and self.met(old) and not self.met(new):
            published = False
        if published and new != old:
            assert self.replace(old, new)
        return ', '.join([f'published {str(published).lower()}', f'quorumMet {str(self.met(self.stored)).lower()}', 'gives the stored note',
                          'the new one' if self.stored == note else 'not the new one'])


SMALL, LARGE = (3, 'small', False), (5, 'large', False)
GOOD_LARGE = (*LARGE, ('good',))


def log_state(state, note, drop):
    """state is (size, tree). The trees `first`, `small` and `large` are prefixes in this order."""
    if not any(valid(line, drop) for line in note[3] if 'itness' not in line):
        return 'TLOG_RESTORE_NOTE CHECKPOINT_FOLLOW_LOG_SIGNATURE'
    if state[1] == 'other':
        return 'INCONSISTENT'
    return 'CURRENT' if state[0] >= note[0] else f'BEHIND next {note[0]} {note[1]}'


def steps_case(case, drop):
    kind, steps = case['repair'], []

    def step(name, result):
        steps.append([name, str(result).lower() if isinstance(result, (bool, int)) else result])

    if kind == 'log':
        original, repaired = (*SMALL, (case['fault'], 'witness')), (*SMALL, ('mlDsa', 'witness'))
        log, used = Log(original, drop=drop), Log(GOOD_LARGE)
        step('publish a larger checkpoint before the repair', log.publish(GOOD_LARGE))
        step('writes before the repair', log.writes)
        step('check the original', log_state((3, 'small'), original, drop))
        for name, state in (('equal state', (3, 'small')), ('larger state', (5, 'large')), ('smaller state', (1, 'first'))):
            step(f'check the repaired note, {name}', log_state(state, repaired, drop))
        step('check again after next is stored', log_state((3, 'small'), repaired, drop))
        step('check the repaired note, another tree', log_state((3, 'other'), repaired, drop))
        step('replace after another write', used.replace(original, repaired))
        step('writes after another write', used.writes)
        step('replace', log.replace(original, repaired))
        step('stored text is the repaired note', log.stored == repaired)
        step('publish a smaller checkpoint', log.publish((1, 'first', False, ('good',))) + f', writes {log.writes}')
        step('publish a larger checkpoint', log.publish(GOOD_LARGE))
    elif kind == 'extension':
        tree, log = (3, 'small', True), Log((3, 'small', True, tuple(case['repaired'])), drop=drop)
        step('publish before the repair', Log((*tree, (case['fault'], 'good')), drop=drop).publish(GOOD_LARGE))
        step('publish after the repair', log.publish(GOOD_LARGE))
        step('writes', log.writes)
    elif kind == 'witness':
        quorum, others = case['quorum'], ('good', 'secondWitness') if case['quorum'] == 'either' else ('good',)
        repaired, with_line = (*SMALL, others), (*LARGE, ('good', 'witness'))
        step('publish before the repair', Log((*SMALL, (*others, 'changedWitnessBit')), quorum, drop).publish(with_line))
        step('larger checkpoint with the line of the witness', Log(repaired, quorum).publish(with_line))
        step('larger checkpoint without it', Log(repaired, quorum).publish(GOOD_LARGE))
        step('smaller checkpoint', Log(repaired, quorum).publish((1, 'first', False, ('good',))))
        log = Log(repaired, quorum)
        step('same tree with a new line of the witness', log.publish((*SMALL, ('good', 'witness'))))
        step('then a larger checkpoint without a line of the witness', log.publish(GOOD_LARGE))
        step('then a larger checkpoint with it', log.publish(with_line))
    elif kind == 'unreadable':
        log = Log('unreadable')
        step('publish', log.publish(GOOD_LARGE))
        step('writes', log.writes)
    else:
        assert kind == 'append'
        # The entries are stored before the checkpoint is published. Without the callback nothing starts.
        given = case['publish']
        step('commitAppend', 'published false' if given else 'TLOG_COMMIT_SETTINGS NOT_COMMITTED')
        step('stored state', '5 large' if given else '3 small')
        step('checkpoint for clients', 'unchanged')
        if given:
            step('members', 'checkpoint published root size')
            step('result', '5 large')
            step('lines of the checkpoint', 'log')
            step('publish it with the line of the witness', Log((*SMALL, ('good',)), 'w').publish((*LARGE, ('mlDsa', 'witness'))))
    return steps[-1][1], steps


def derive(case, drop=None):
    if 'entry' in case:
        return entry_case(case, drop), None
    if 'repair' in case:
        return steps_case(case, drop)
    return (signature_case if 'R' in case else key_case)(case, drop)


prefix, cases = 'ed25519-small-order-', vector['cases']
assert len({case['id'] for case in cases}) == len(cases)
counts = {}
for case in cases:
    assert case['id'].startswith(prefix)
    assert derive(case) == (case['expected'], case.get('outcome')), case['id']
    kind = 'entry' if 'entry' in case else 'repair' if 'repair' in case else 'signature' if 'R' in case else 'key'
    counts[kind] = counts.get(kind, 0) + 1

# Every encoding of the eight points is there as a key and as R, and the equation without the
# factor 8 holds for each of these signatures. So only the rule for R refuses them.
encodings = {(y + shift | sign << 255).to_bytes(32, 'little') for _, y in POINTS for shift in (0, P) for sign in (0, 1) if y + shift < 1 << 255}
assert len(encodings) == 14
for member, group in (('key', [case for case in cases if 'hex' in case.get('key', {})]), ('R', [case for case in cases if 'hex' in case.get('R', {})])):
    assert {bytes.fromhex(case[member]['hex']) for case in group} == encodings and len(group) == 14
    assert member == 'key' or all(signature_facts(case)[0] for case in group)

changed = {drop: {case['id'][len(prefix):] for case in cases if derive(case, drop) != (case['expected'], case.get('outcome'))}
           for drop in ('key', 'R', 'mixed order admitted', 'equation without the factor 8')}
assert changed['key'] == {case['id'][len(prefix):] for case in cases if case.get('key', {}).get('hex')}
assert changed['mixed order admitted'] == {f'key-of-mixed-order-{i}' for i in range(1, 8)} | {f'r-of-mixed-order-{i}' for i in range(1, 8)}
assert changed['equation without the factor 8'] == {'only-the-equation-with-factor-8'}
with_small_r = {case['id'][len(prefix):] for case in cases if 'hex' in case.get('R', {}) or 'smallR' in (*case.get('lines', ()), case.get('fault'))}
# These have another valid log line that is enough, or do not look at log lines.
same = {name for name in with_small_r if name.startswith('witness-faults-')} | \
    {f'{name}-small-r-and-good' for name in ('compare-checkpoints', 'verify-inconsistency', 'compare-witness-views-stored', 'check-log-state')}
assert changed['R'] == with_small_r - same, (with_small_r - same) ^ changed['R']
print(f"independent Ed25519 small-order replay: {len(cases)} cases ({', '.join(f'{value} {name}' for name, value in counts.items())}), 14 encodings of 8 points, 4 red controls")
