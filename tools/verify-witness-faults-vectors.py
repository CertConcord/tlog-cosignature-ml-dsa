#!/usr/bin/env python3
"""Independently check vectors/witness-faults.json.

Verifies the lines of the listed witness keys, the proof of each case and the trees, and
derives the keys, the two statements of each key and the faults. The proofs and trees use
the functions of tools/verify-checkpoint-follow-vectors.py. Red controls change one rule
each and must change exactly the listed cases. Random policies show that two checkpoints
that both meet the quorum have at least the number of common keys that the thresholds of
the groups give.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
vector = json.loads((root / 'vectors/witness-faults.json').read_bytes())
for path, expected in vector['sourceVectors'].items():
    assert follow.sha((root / path).read_bytes()).hex() == expected, path
# The functions read these names of their module.
follow.vector = vector
checkpoints = {'one': follow.checkpoints['one'], **vector['checkpoints']}
texts = {**follow.policies['lines'], **{name: line['text'] for name, line in vector['lines'].items()}}
follow.vkeys = vkeys = {**follow.policies['vkeys'], **{name: follow.verifier_text(key) for name, key in vector['keys'].items()}}
TREES, LATER, EVIDENCE = 'INCONSISTENT_TREES', 'SMALLER_LATER', 'CHECKPOINT_FOLLOW_EVIDENCE'

for name, item in vector['checkpoints'].items():
    actual = follow.range_hash(item['tree'], 0, int(item['size'])).hex()
    assert item['size'] == item['tree']['size'] and (actual == item['rootHex']) != item.get('rootIsNotOfTree', False), name


def verifies(key, item, payload):
    length = 8 + shared.SIG[key[2]]
    return len(payload) == length and payload[:8] != bytes(8) and shared.ml_dsa_verifies(key, item['origin'], int(item['size']), bytes.fromhex(item['rootHex']), payload)


for name, line in vector['lines'].items():
    key = shared.verifier_key(vkeys[line['key']].encode(), vector['keys'][line['key']]['role'])
    key_name, identifier, payload = follow.split_line(line['text'])
    assert (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == int(line['timestamp']), name
    assert verifies(key, checkpoints[line['checkpoint']], payload) != (line.get('damaged', False) or line['timestamp'] == '0'), name


def statements(side, witnesses):
    """The statement of each listed witness key with a valid line."""
    item, rows = checkpoints[side['checkpoint']], {}
    for name in side['lines']:
        key_name, identifier, payload = follow.split_line(texts[name])
        rows[key_name, identifier] = payload
    return {node: {'size': str(item['size']), 'rootHex': item['rootHex'], 'timestamp': str(int.from_bytes(rows[key[:2]][:8], 'big'))}
            for node, key in witnesses.items() if key[:2] in rows and verifies(key, item, rows[key[:2]])}


def shows_two_trees(a, b, evidence, check_proof=True, same_statement=False):
    """True or False, or None if the evidence does not hold."""
    computed, proof = evidence['computedRootHex'], [bytes.fromhex(item) for item in evidence['proof']]
    a, b = ({'size': int(item['size']), 'root': bytes.fromhex(item['rootHex'])} for item in (a, b))
    if follow.contradicts(a, b):
        return (same_statement or a != b) if computed is None and not proof else None
    if computed is None and not proof:
        return False
    small, large = sorted([a, b], key=lambda item: item['size'])
    if computed is None or not 0 < small['size'] < large['size'] or bytes.fromhex(computed) == small['root']:
        return None
    return True if not check_proof or follow.holds(small['size'], large['size'], bytes.fromhex(computed), large['root'], proof) else None


def later(a, b, direction=1, equal_counts=False):
    (t1, s1), (t2, s2) = sorted((direction * int(item['timestamp']), int(item['size'])) for item in (a, b))
    return s2 < s1 if t1 < t2 else equal_counts and s1 != s2


def derive(case, join_names=False, one_line=False, stop_at_bad_line=False, **rule):
    logs, witnesses, _, _ = follow.read_policy(case['policy'])
    sides = [case['stored'], case['received']]
    a, b = (checkpoints[side['checkpoint']] for side in sides)
    if a['origin'] != b['origin']:
        return {'expected': 'CHECKPOINT_FOLLOW_ORIGIN'}
    if a['origin'] not in {key[0] for key in logs}:
        return {'expected': 'WITNESS_FAULTS_ORIGIN'}
    fork = shows_two_trees(a, b, case['evidence'], **{name: rule[name] for name in ('check_proof', 'same_statement') if name in rule})
    if fork is None:
        return {'expected': EVIDENCE}
    signed = [statements(side, witnesses) for side in sides]
    if stop_at_bad_line:
        for side, valid in zip(sides, signed):
            rows = {follow.split_line(texts[name])[:2] for name in side['lines']}
            if any(key[:2] in rows and node not in valid for node, key in witnesses.items()):
                return {'expected': 'TLOG_POLICY_WITNESS_SIGNATURE'}
    result = []
    for node, key in witnesses.items():
        first, second = (valid.get(node) for valid in signed)
        if join_names and not (first and second):
            of_name = lambda valid: next((item for other, item in valid.items() if witnesses[other][0] == key[0]), None)
            first, second = first or (second and of_name(signed[0])), second or (first and of_name(signed[1]))
        if one_line and (first or second):
            absent = lambda item: {'size': item['size'], 'rootHex': item['rootHex'], 'timestamp': (first or second)['timestamp']}
            first, second = first or absent(a), second or absent(b)
        if not (first and second):
            continue
        faults = [TREES] * fork + [LATER] * later(first, second, **{name: rule[name] for name in ('direction', 'equal_counts') if name in rule})
        result.append({'name': node.decode(), 'keyName': key[0], 'keyIDHex': key[1].hex(), 'algorithm': key[2], 'stored': first, 'received': second, 'faults': faults})
    expected = ' '.join(f"{item['name']}:{'+'.join(item['faults']) or 'NONE'}" for item in result) or 'NO_COMMON_KEY'
    return {'expected': expected, 'origin': a['origin'], 'witnesses': result}


assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 56
for case in vector['cases']:
    actual = derive(case)
    assert actual == {field: case[field] for field in ('expected', 'origin', 'witnesses') if field in case}, (case['id'], actual)
# Without a proof the function cannot know a fork. The trees show which cases have one.
unknown = set()
for case in vector['cases']:
    small, large = sorted((checkpoints[case[side]['checkpoint']] for side in ('stored', 'received')), key=lambda item: int(item['size']))
    if 'witnesses' in case and 'tree' in large and 'tree' in small:
        fork = follow.range_hash(large['tree'], 0, int(small['size'])).hex() != small['rootHex'] and small != large
        named = {TREES in item['faults'] for item in case['witnesses']}
        assert not (True in named and not fork), case['id']
        if fork and False in named:
            unknown.add(case['id'].removeprefix('witness-faults-'))
assert unknown == {'fork-without-a-proof', 'fork-without-a-proof-smaller-size-later'}, unknown

changed = lambda **rule: {case['id'].removeprefix('witness-faults-') for case in vector['cases'] if derive(case, **rule)['expected'] != case['expected']}
BAD_PROOFS = {'proof-is-of-other-checkpoints', 'proof-is-of-another-larger-tree', 'proof-is-changed', 'computed-root-is-changed', 'computed-root-without-a-proof'}
controls = {
    'equal times are a fault': (changed(equal_counts=True), {'two-sizes-in-one-second', 'fork-in-one-second'}),
    'keys of one name are joined': (changed(join_names=True), {'old-and-new-key-of-one-name'}),
    'a proof is not checked': (changed(check_proof=False), BAD_PROOFS),
    'one statement twice is a fork': (changed(same_statement=True), {'empty-tree-with-another-root-signed-twice'}),
    'a bad line fails the call': (changed(stop_at_bad_line=True), {'damaged-line-of-one-key', 'damaged-line-of-the-only-key', 'line-with-time-zero', 'line-of-another-checkpoint',
                                                                'mldsa44-line-damaged', 'mldsa44-line-short', 'mldsa44-line-with-time-zero'}),
}
for control, (actual, expected) in controls.items():
    assert actual == expected, (control, sorted(actual ^ expected))
with_later = {case['id'].removeprefix('witness-faults-') for case in vector['cases'] if LATER in case['expected']}
assert with_later <= changed(direction=-1) and {'larger-size-later', 'larger-size-after-the-empty-tree'} <= changed(direction=-1)
assert {'fork-without-a-common-key', 'smaller-size-later-from-another-key', 'damaged-line-of-one-key', 'mldsa44-on-one-side'} <= changed(one_line=True)


def least(node, groups):
    """The least number of keys that two sets have in common if each satisfies the node."""
    if node not in groups:
        return 1
    threshold, members = groups[node]
    return sum(sorted(least(member, groups) for member in members)[:max(0, 2 * threshold - len(members))])


rand, reached, RUNS = random.Random(20261224), 0, 20000
for _ in range(RUNS):
    names, groups = [f'w{i}' for i in range(rand.randint(1, 8))], {}
    free = list(names)
    for index in range(rand.randint(0, 2)):
        members = rand.sample(free, rand.randint(1, len(free)))
        groups[f'g{index}'] = (rand.randint(1, len(members)), members)
        free = [name for name in free if name not in members] + [f'g{index}']
    groups['top'] = (rand.randint(1, len(free)), free)
    signers = []
    while len(signers) < 2:
        chosen = {name for name in names if rand.random() < 0.7}
        if shared.witnessed('top', groups, chosen) or chosen == set(names):
            signers.append(chosen)
    common, bound = len(signers[0] & signers[1]), least('top', groups)
    assert common >= bound, (groups, signers)
    reached += common == bound > 0
assert reached > RUNS // 100, reached
print(f"witness faults vectors verified: {len(vector['cases'])} pairs, {len(vector['lines'])} lines; {RUNS} random policies;",
      '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
