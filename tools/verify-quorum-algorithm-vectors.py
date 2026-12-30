#!/usr/bin/env python3
"""Replay the quorum algorithm vectors with Python signature verification."""

import base64
import itertools
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path

import tlog_policy_verify as shared

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/quorum-algorithm.json').read_bytes())
at, skew, origin = vector['at'], vector['maxFutureSkew'], vector['origin']
keys = {name: shared.verifier_key(text.encode(), 'log' if name == 'log' else 'witness')
        for name, text in vector['keys'].items()}
checkpoints = vector['checkpoints']
leaf = sha256(b'\x00' + vector['record'].encode()).digest()
next_leaf = sha256(b'\x00' + vector['nextRecord'].encode()).digest()
larger_root = sha256(b'\x01' + leaf + next_leaf).digest()
assert (checkpoints['two']['size'], bytes.fromhex(checkpoints['two']['rootHex'])) == (2, larger_root)
assert bytes.fromhex(checkpoints['one']['rootHex']) == leaf
assert bytes.fromhex(checkpoints['empty']['rootHex']) == sha256(b'').digest()
assert checkpoints['crowded']['rootHex'] == checkpoints['one']['rootHex']
max_bytes, max_lines = 1048576, 64
quorum_error = 'TLOG_POLICY_QUORUM_NOT_MET'
lines = vector['lines']


def body(checkpoint):
    info = checkpoints[checkpoint]
    digest = base64.b64encode(bytes.fromhex(info['rootHex'])).decode()
    extension = ('x' * info['extension'] + '\n') if 'extension' in info else ''
    return f"{origin}\n{info['size']}\n{digest}\n{extension}"


def unknown(name):
    return f'— {name} AAAAAAA=\n'


def note_data(note_id):
    note = vector['notes'][note_id]
    return (note.get('checkpoint', 'one'),
            [*note['lines'], *(f'unlisted.example/{i}' for i in range(note.get('fill', 0)))])


def line_text(name):
    return lines[name] if name in lines else unknown(name)


def text(checkpoint, names):
    return body(checkpoint) + '\n' + ''.join(map(line_text, names))


def unpack(line):
    dash, signer, encoded = lines[line].rstrip('\n').split(' ')
    assert dash == '—'
    data = shared.strict_base64(encoded)
    return (signer, data[:4]), data[4:]


def size_and_root(checkpoint):
    info = checkpoints[checkpoint]
    return info['size'], bytes.fromhex(info['rootHex'])


def witness_lines(checkpoint, names):
    size, digest = size_and_root(checkpoint)
    return {identity: (int.from_bytes(payload[:8], 'big'), payload, size, digest)
            for identity, payload in map(unpack, (name for name in names if name in lines))}


def authenticated_witness(key, signed):
    stamp, payload, size, digest = signed
    return stamp > 0 and shared.ml_dsa_verifies(key, origin, size, digest, payload)


def sets_for(quorum, groups):
    if quorum not in groups:
        return [frozenset([quorum])]
    k, members = groups[quorum]
    return [frozenset().union(*parts) for selection in itertools.combinations(members, k)
            for parts in itertools.product(*(sets_for(member, groups) for member in selection))]


def intersection_pair(quorum, groups):
    if quorum not in groups:
        return {quorum}, {quorum}
    threshold, members = groups[quorum]
    def overlap(member):
        candidates = sets_for(member, groups)
        return min(len(a & b) for a, b in itertools.product(candidates, repeat=2))
    shared_members = set(sorted(members, key=overlap)[:max(0, 2 * threshold - len(members))])
    first, second = set(), set()
    for member in shared_members:
        a, b = intersection_pair(member, groups)
        first, second = first | a, second | b
    rest = [member for member in members if member not in shared_members]
    need = threshold - len(shared_members)
    first.update(*(sets_for(member, groups)[0] for member in rest[:need]))
    second.update(*(sets_for(member, groups)[0] for member in rest[need:2 * need]))
    return first, second


class Model:
    def __init__(self, case, rule=None):
        self.case = case
        self.rule = rule
        self.setting = case.get('settings', {}).get('countMlDsa44', False)
        self.flag = {'mlDsa44Counted': True} if self.setting is True else {}
        self.max_age = case.get('maxAge')

    def read_policy(self, policy_id):
        policy = vector['policies'][policy_id]
        data = ('\n'.join([f"log {vector['keys']['log']}",
            *(f"witness {name} {vector['keys'][name]} https://witness.example/{name}" for name in policy['witnessIds']),
            *policy.get('groups', []), f"quorum {policy['quorum']}"]) + '\n').encode()
        setting = bool(self.setting) if self.rule == 'coerce settings' else self.setting
        if self.rule == 'inspect bytes first' and self.case.get('badPolicy'):
            shared.parse_policy(b'')
        return shared.parse_policy(b'' if self.case.get('badPolicy') else data, count_ml_dsa_44=setting)

    def eligible(self, policy, key):
        return self.rule == 'count all algorithms' or shared.can_count(policy, key)

    def enough(self, policy, names):
        _, witnesses, groups, quorum = policy
        usable = {name for name in names if name in witnesses and self.eligible(policy, witnesses[name])}
        return quorum == b'none' or shared.witnessed(quorum, groups, usable)

    def check(self, policy, checkpoint, names, max_age):
        logs, witnesses, _, _ = policy
        found = witness_lines(checkpoint, names)
        log = logs[0]
        assert shared.ed25519.verify(log[3], body(checkpoint).encode(), found[log[:2]][1])
        counted, rejected = [], []
        for name, key in witnesses.items():
            signed = found.get(key[:2])
            if signed is None:
                continue
            eligible = self.eligible(policy, key)
            if self.rule != 'ignore excluded signature faults' or eligible:
                shared.need(authenticated_witness(key, signed), 'TLOG_POLICY_WITNESS_SIGNATURE')
            stamp = signed[0]
            time_reason = 'FUTURE' if stamp > at + skew else 'STALE' if max_age is not None and at - stamp > max_age else None
            reason = 'ALGORITHM' if not eligible else time_reason
            if self.rule == 'time before algorithm' and time_reason:
                reason = time_reason
            if reason:
                rejected.append([name.decode(), reason])
            else:
                counted.append(name)
        details = dict(counted=[name.decode() for name in counted], notCounted=rejected, **self.flag)
        outcome = 'VALID' if self.enough(policy, counted) else quorum_error
        if self.rule is None:
            settings = {'at': at, 'maxFutureSkew': skew, **({} if max_age is None else {'maxAge': max_age})}
            code, good, other, _ = shared.check_note(text(checkpoint, names), policy, settings)
            assert (code, [r['name'] for r in good], [[r['name'], r['reason']] for r in other]) == (
                outcome, details['counted'], details['notCounted'])
        return outcome, details

    def fit(self, checkpoint, fixed, ranked):
        used = list(fixed)
        free = max_bytes - len(text(checkpoint, used).encode())
        for name in ranked:
            width = len(line_text(name).encode())
            if len(used) < max_lines and width <= free:
                used.append(name)
                free -= width
        return used[len(fixed):]

    def collect(self, policy, checkpoint, names):
        _, witnesses, groups, quorum = policy
        seen = witness_lines(checkpoint, names)
        retained = [name for name, key in witnesses.items() if key[:2] in seen]
        assert not retained or self.case['keepLines']
        assert all(authenticated_witness(witnesses[name], seen[witnesses[name][:2]]) for name in retained)
        arrivals = [name for name in witnesses if name not in retained and name.decode() in self.case['responses']]
        assert all(authenticated_witness(witnesses[name], witness_lines(checkpoint, [name.decode()])[witnesses[name][:2]])
                   for name in arrivals)
        ranked = arrivals if self.rule == 'collect by policy order' else sorted(arrivals, key=lambda name: not self.eligible(policy, witnesses[name]))
        chosen = self.fit(checkpoint, names, [name.decode() for name in ranked])
        if len(chosen) < len(arrivals) and not self.enough(policy, [*retained, *(name.encode() for name in chosen)]):
            pool = [name for name in [*retained, *arrivals] if self.eligible(policy, witnesses[name])]
            candidates = [candidate for candidate in sets_for(quorum, groups) if candidate <= set(pool)]
            for by_bytes in (False, True):
                def cost(candidate):
                    new = candidate - set(retained)
                    size = sum(len(line_text(name.decode()).encode()) for name in new)
                    return (size, len(new)) if by_bytes else (len(new), size)
                if not candidates:
                    break
                first = min(candidates, key=cost)
                order = [name.decode() for name in sorted(ranked, key=lambda name: name not in first)]
                better = self.fit(checkpoint, names, order)
                if first <= set(retained) | {name.encode() for name in better}:
                    chosen = better
                    break
        appended = chosen if self.rule == 'append in selection order' else [name.decode() for name in arrivals if name.decode() in chosen]
        order = [*names, *appended]
        code, details = self.check(policy, checkpoint, order, None)
        reports = ['KEPT' if name in retained else 'ADDED' if name.decode() in chosen else 'WITNESS_NO_SPACE' for name in witnesses]
        return ('MET' if code == 'VALID' else 'NOT_MET',
                dict(lines=order, verified=details if code == 'VALID' else None, witnesses=reports, **self.flag))

    def publish(self, policy, checkpoint, names):
        if 'stored' in self.case:
            stored_checkpoint, stored = note_data(self.case['stored'])
            stored_code, details = self.check(policy, stored_checkpoint, stored, None)
            # A line after the limit counts when its time is reached, if the clock can give that time.
            times = {name: line[0] for name, line in ((n.decode(), witness_lines(stored_checkpoint, stored).get(k[:2]))
                     for n, k in policy[1].items()) if line}
            future = [name for name, reason in details['notCounted'] if reason == 'FUTURE' and times[name] <= 2 ** 53 - 1 + skew]
            later = stored_code == 'VALID' or self.rule != 'ignore a later quorum' and self.enough(
                policy, [name.encode() for name in [*details['counted'], *future]])
            given_code, _ = self.check(policy, checkpoint, names, None)
            if size_and_root(stored_checkpoint)[0] < size_and_root(checkpoint)[0]:
                assert size_and_root(stored_checkpoint) == (1, leaf)
                assert size_and_root(checkpoint) == (2, larger_root)
                if later and given_code != 'VALID' and self.rule != 'always publish larger':
                    return ('MET' if stored_code == 'VALID' else 'NOT_MET', dict(lines=stored, published=False, **self.flag))
                return ('MET' if given_code == 'VALID' else 'NOT_MET', dict(lines=names, published=True, **self.flag))
            assert stored_checkpoint == checkpoint
            listed = list(dict.fromkeys([*names[:1], *[name.decode() for name in policy[1] if name.decode() in names + stored]]))
            listed = [name for name in listed if not name.startswith('unlisted.')]
            unlisted = list(dict.fromkeys(name for name in names + stored if name.startswith('unlisted.')))
            def extra(name):
                return name != names[0] and not self.eligible(policy, policy[1][name.encode()])
            ranked = listed if self.rule == 'join by policy order' else sorted(listed, key=extra)
            kept = set(self.fit(checkpoint, [], [*ranked, *unlisted]))
            names = [name for name in [*listed, *unlisted] if name in kept]
        code, _ = self.check(policy, checkpoint, names, None)
        return ('MET' if code == 'VALID' else 'NOT_MET', dict(lines=names, published=True, **self.flag))

    def intersection(self, policy):
        _, witnesses, groups, quorum = policy
        if quorum == b'none':
            return 'INTERSECTION', dict(minKeys=0, minNames=0, first=[], second=[], common=[], quorumNone=True, **self.flag)
        if self.rule != 'count all algorithms':
            witnesses, groups = shared.reachable_quorum(policy)
        possible = sets_for(quorum, groups)
        first, second = intersection_pair(quorum, groups)
        keys = min(len(a & b) for a, b in itertools.product(possible, repeat=2))
        name_sets = [{witnesses[name][0] for name in subset} for subset in possible]
        names = min(len(a & b) for a, b in itertools.product(name_sets, repeat=2))
        assert len(first & second) == keys
        def labels(subset):
            return [name.decode() for name in witnesses if name in subset]
        return 'INTERSECTION', dict(minKeys=keys, minNames=names, first=labels(first), second=labels(second),
                                    common=labels(first & second), quorumNone=False, **self.flag)

    def derive(self):
        case, flag = self.case, self.flag
        policy = self.read_policy(case['policy'])
        _, witnesses, _, quorum = policy
        call = case['call']
        if call == 'parseTlogPolicy':
            return 'ADMITTED', dict(witnesses=[name.decode() for name in witnesses], quorum=quorum.decode(), **flag)
        if call == 'quorumIntersection':
            return self.intersection(policy)
        checkpoint, names = note_data(case['note'])
        if call in ('verifyCheckpointPolicy', 'verifyTlogProof', 'renewTlogProof'):
            code, previous = self.check(policy, checkpoint, names, None if call == 'renewTlogProof' else self.max_age)
            if code == 'VALID' and call != 'verifyCheckpointPolicy':
                assert size_and_root(checkpoint) == (1, leaf)
            if call == 'verifyTlogProof' and code == 'VALID':
                return code, dict(index=0, **previous)
            if call != 'renewTlogProof':
                return code, previous
            if code != 'VALID':
                return code, dict(part='previous', **previous)
            next_policy = self.read_policy(case['nextPolicy'])
            target, included = note_data(case['next'])
            code, renewed = self.check(next_policy, target, included, self.max_age)
            if code != 'VALID':
                return code, dict(part='renewed', **renewed)
            assert size_and_root(target) == (1, leaf)
            return 'RENEWED', dict(previous=previous, renewed=renewed)
        if call in ('collectSubtreeSignatures', 'verifySubtreeSignatures'):
            signed = case['signatures']
            assert size_and_root(checkpoint) == (1, leaf)
            for name in signed:
                key = witnesses[name.encode()]
                signature = shared.strict_base64(vector['subtreeSignatures'][name])
                assert shared.ml_dsa_verifies(key, origin, 1, leaf, bytes(8) + signature)
                if call == 'collectSubtreeSignatures':
                    assert authenticated_witness(key, witness_lines(checkpoint, names)[key[:2]])
            enough = self.enough(policy, [name.encode() for name in signed])
            verdicts = {'witnesses': ['SIGNED'] * len(signed)} if call == 'collectSubtreeSignatures' else {}
            return ('MET' if enough else 'NOT_MET', dict(signatures=signed, quorumNone=quorum == b'none', **verdicts, **flag))
        if call == 'collectWitnessLines':
            return self.collect(policy, checkpoint, names)
        if call == 'publishCheckpoint':
            return self.publish(policy, checkpoint, names)
        if call in ('compareCheckpoints', 'compareWitnessViews'):
            stored, stored_lines = note_data(case['stored'])
            def status(checkpoint_id, rows, age=None):
                code, _ = self.check(policy, checkpoint_id, rows, age)
                return dict(policy='MET' if code == 'VALID' else code, **flag)
            old, new = status(stored, stored_lines), status(checkpoint, names, self.max_age)
            if call == 'compareCheckpoints':
                assert size_and_root(stored) == size_and_root(checkpoint)
                return 'SAME', dict(stored=old, received=new)
            assert size_and_root(stored) == (0, sha256(b'').digest())
            assert size_and_root(checkpoint) == (1, leaf)
            key = witnesses[b'a']
            line = witness_lines(checkpoint, names)[key[:2]]
            assert authenticated_witness(key, line) and line[0] <= at + skew
            return 'CONSISTENT', dict(witnesses=['VALID'], newest=dict(source='a', **new))
        raise AssertionError(call)


def derive(case, rule=None):
    try:
        return Model(case, rule).derive()
    except shared.Refused as error:
        return str(error), {}


cases = {case['id'].removeprefix('quorum-algorithm-'): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) and all(case['id'].startswith('quorum-algorithm-') for case in cases.values())
baseline = {name: derive(case) for name, case in cases.items()}
for name, case in cases.items():
    assert baseline[name] == (case['expected'], case['result']), (name, baseline[name])
controls = {
    'coerce settings': {'parse-number', 'parse-zero', 'parse-string', 'parse-null', 'parse-array', 'parse-object', 'parse-invalid-setting-before-bytes'},
    'inspect bytes first': {'parse-invalid-setting-before-bytes'},
    'time before algorithm': {'checkpoint-future-default', 'checkpoint-stale-default'},
    'ignore excluded signature faults': {'checkpoint-bad-default', 'checkpoint-short-default', 'checkpoint-zero-default'},
    'collect by policy order': {'collect-keep-space-default'},
    'join by policy order': {'publish-join-space-default'},
    'ignore a later quorum': {'publish-later-quorum-open'},
    'append in selection order': {'collect-all-space-default'},
    'always publish larger': {'publish-larger-without-quorum-open', 'publish-later-quorum-open'},
    'count all algorithms': {
        'checkpoint-fresh-default', 'checkpoint-future-default', 'checkpoint-stale-default', 'checkpoint-mixed-default',
        'subtree-collect-default', 'subtree-verify-default', 'collect-default', 'collect-all-space-default', 'collect-space-default', 'collect-keep-space-default', 'collect-space-shortest-default',
        'publish-default', 'publish-join-space-default', 'publish-larger-without-quorum-default', 'publish-later-quorum-default', 'intersection-unreachable-default', 'intersection-drop-group-default',
        'intersection-size-default', 'compare-checkpoints-default', 'compare-views-default', 'proof-default',
        'renew-previous-default', 'renew-next-default',
    },
}
for rule, expected in controls.items():
    changed = {name for name, case in cases.items() if derive(case, rule) != baseline[name]}
    assert changed == expected, (rule, sorted(changed - expected), sorted(expected - changed))
print('quorum-algorithm vectors verified', dict(Counter(case['call'] for case in cases.values())))
