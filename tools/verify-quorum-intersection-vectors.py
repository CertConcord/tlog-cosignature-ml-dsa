#!/usr/bin/env python3
"""Independently check vectors/quorum-intersection.json.

For policies with up to 12 reachable witness keys, both numbers come from all pairs of
minimal satisfying sets. For the larger ones a table over the members counts how many of
them each set has. The stored pair of sets shows that the number can be reached. The
checkpoint pairs use the functions of tools/verify-checkpoint-follow-vectors.py. Red
controls change one rule each and must change exactly the listed cases.
"""

import hashlib
import importlib.util
import itertools
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
vector = json.loads((root / 'vectors/quorum-intersection.json').read_bytes())
# The functions read these names of their module.
follow.vector = vector
follow.start, follow.skew = at, skew = vector['at'], 30
follow.checkpoints = checkpoints = vector['checkpoints']
follow.texts = {name: line['text'] for name, line in vector['lines'].items()}
vkeys = {name: follow.verifier_text(key) for name, key in vector['keys'].items()}
follow.vkeys = vkeys
SPKI = '30820a32300b060960864801650304031303820a2100'


def placeholder(match):
    if match[1] not in vkeys:
        name, index = match[1].split(':')
        raw = hashlib.shake_256(f"{vector['keyLabelAscii']}{name}:{index}".encode()).hexdigest(2592)
        vkeys[match[1]] = follow.verifier_text({'role': 'witness', 'name': f'witness.example/{name}', 'algorithm': 'ml-dsa-87', 'spkiHex': SPKI + raw})
    return vkeys[match[1]]


def read_policy(lines):
    return shared.parse_policy(''.join(re.sub('<([a-z0-9:-]+)>', placeholder, line) + '\n' for line in lines).encode())


def leaves(node, groups):
    return [leaf for member in groups[node][1] for leaf in leaves(member, groups)] if node in groups else [node]


def minimal_sets(node, groups):
    """All sets of witnesses that satisfy the node and have no satisfying proper part."""
    if node not in groups:
        return [frozenset([node])]
    threshold, members = groups[node]
    options = {member: minimal_sets(member, groups) for member in members}
    return [frozenset().union(*choice) for chosen in itertools.combinations(members, threshold)
            for choice in itertools.product(*(options[member] for member in chosen))]


def table_cost(node, groups):
    """The least number of common keys, from the number of members that each set has."""
    if node not in groups:
        return 1
    threshold, members = groups[node]
    best = {(0, 0): 0}
    for member in members:
        cost, after = table_cost(member, groups), dict(best)
        for (a, b), total in best.items():
            for state, extra in (((a + 1, b), 0), ((a, b + 1), 0), ((a + 1, b + 1), cost)):
                if max(state) <= threshold and total + extra < after.get(state, 1 << 30):
                    after[state] = total + extra
        best = after
    return best[threshold, threshold]


def stored_pair(node, groups):
    """The pair by the rule of the draft: the cheapest members are shared, ties and the rest in file order."""
    if node not in groups:
        return {node}, {node}
    threshold, members = groups[node]
    ranked = sorted(range(len(members)), key=lambda i: (table_cost(members[i], groups), i))
    both = {members[i] for i in ranked[:max(0, threshold - (len(members) - threshold))]}
    rest, need = [member for member in members if member not in both], threshold - len(both)
    first, second = set(), set()
    for member in both:
        a, b = stored_pair(member, groups)
        first, second = first | a, second | b
    for member in rest[:need]:
        first |= least_set(member, groups)
    for member in rest[need:2 * need]:
        second |= least_set(member, groups)
    return first, second


def least_set(node, groups):
    if node not in groups:
        return {node}
    threshold, members = groups[node]
    return set().union(*(least_set(member, groups) for member in members[:threshold]))


def derive(case, spread_is_counted=False, unreachable_counts=False, names_are_keys=False):
    policy = read_policy(case['policy'])
    quorum = policy[3]
    try:
        witnesses, groups = shared.reachable_quorum(policy)
    except shared.Refused as error:
        return {'expected': str(error)}
    if quorum == b'none':
        return {'minKeys': 0, 'minNames': 0, 'quorumNone': True, 'first': [], 'second': [], 'common': []}
    reached = leaves(quorum, groups)
    name_of = {node: node if names_are_keys else key[0] for node, key in witnesses.items()}
    considered = list(witnesses) if unreachable_counts else reached
    nodes = [set(leaves(node, groups)) for node in [*reached, *groups]]
    # Some member must hold all keys of a name and no other key.
    whole = all({node for node in considered if name_of[node] == name} in nodes for name in {name_of[node] for node in reached})
    if len(reached) <= 12:
        sets = list(set(minimal_sets(quorum, groups)))
        pairs = [(a, b) for a in sets for b in sets]
        keys = min(len(a & b) for a, b in pairs)
        names = min(len({name_of[item] for item in a} & {name_of[item] for item in b}) for a, b in pairs)
        assert keys == table_cost(quorum, groups)
    else:
        keys = names = table_cost(quorum, groups)
        assert len({name_of[node] for node in reached}) == len(reached)
    first, second = stored_pair(quorum, groups)
    ordered = lambda chosen: [node.decode() for node in witnesses if node in chosen]
    assert shared.witnessed(quorum, groups, first) and shared.witnessed(quorum, groups, second) and len(first & second) == keys, case['id']
    return {'minKeys': keys, 'minNames': names if whole or spread_is_counted else None, 'quorumNone': False,
            'first': ordered(first), 'second': ordered(second), 'common': ordered(first & second)}


FIELDS = ('minKeys', 'minNames', 'quorumNone', 'first', 'second', 'common')
assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 43
for case in vector['cases']:
    actual, expected = derive(case), {field: case[field] for field in FIELDS}
    assert actual == expected, (case['id'], actual, expected)
    assert case['expected'] == f"KEYS_{actual['minKeys']}_NAMES_{json.dumps(actual['minNames'])}", case['id']

for name, item in checkpoints.items():
    assert item['size'] == item['tree']['size'] and follow.range_hash(item['tree'], 0, int(item['size'])).hex() == item['rootHex'], name
assert len(vector['forks']) == 4
for case in vector['forks']:
    policy, (small, large) = read_policy(case['policy']), [checkpoints[side['checkpoint']] for side in case['notes']]
    notes = [follow.read_side(side, policy)['note'] for side in case['notes']]
    assert [follow.policy_result(note, policy, {'at': at, 'maxFutureSkew': skew}) for note in notes] == case['results'] == case['expected'].split('_AND_'), case['id']
    assert small['origin'] == large['origin'] and int(small['size']) < int(large['size']), case['id']
    fits = follow.range_hash(large['tree'], 0, int(small['size'])).hex() == small['rootHex']
    assert case['comparison'] == ('NEWER' if fits else 'INCONSISTENT') and not fits, case['id']
    assert case['minKeys'] == derive(case)['minKeys'], case['id']
    # Two passing checkpoints have at least the derived number of common witness keys.
    signers = [{vector['lines'][line]['key'] for line in side['lines']} - {'log'} for side in case['notes']]
    assert case['results'] != ['MET', 'MET'] or len(signers[0] & signers[1]) >= case['minKeys'], case['id']

changed = lambda **rule: {case['id'].removeprefix('quorum-intersection-') for case in vector['cases'] if derive(case, **rule) != derive(case)}
SPREAD = {'two-keys-of-one-name-as-members', 'one-name-in-two-groups', 'one-name-in-a-group-and-beside-it'}
controls = {
    'spread keys of one name get a number': (changed(spread_is_counted=True), SPREAD),
    'keys outside the quorum are considered': (changed(unreachable_counts=True), {'second-key-is-outside-the-quorum', 'second-key-is-in-an-unused-group'}),
    'each key is a name': (changed(names_are_keys=True), SPREAD | {
        'two-keys-of-one-witness', 'two-keys-of-one-witness-in-a-majority', 'two-keys-of-each-witness', 'all-keys-of-one-witness', 'two-keys-of-one-witness-must-both-sign',
        'fewest-names-need-another-pair'}),
}
for control, (actual, expected) in controls.items():
    assert actual and actual == expected, (control, sorted(actual), sorted(expected))
print(f"quorum intersection vectors verified: {len(vector['cases'])} policies, {len(vector['forks'])} checkpoint pairs;",
      '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
