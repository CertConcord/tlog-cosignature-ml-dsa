#!/usr/bin/env python3
"""Independently check vectors/tlog-commit-late-signature.json.

The append and its two signatures are the models of the two verifiers that are loaded below.
This file replays the cases, and then runs calls with slow signers in random orders, with
faults and stops. When the last signature of a checkpoint that a caller gets or that goes to
`publish` was complete, no larger state may have been stored. Models with one rule left out
must break this.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_previous_key', root / 'tools/verify-tlog-commit-previous-key-vectors.py')
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
commit, follow, tree, numbered = previous.commit, previous.follow, previous.tree, previous.numbered
vector = json.loads((root / 'vectors/tlog-commit-late-signature.json').read_bytes())
origin = vector['origin']
KEYS = {name: previous.key_of(origin, value) for name, value in vector['keys'].items()}
assert {key[2] for key in KEYS.values()} == {'ml-dsa-87'} and len({key[1] for key in KEYS.values()}) == 2
# The model takes the names of the lines from its own module.
lines = previous.lines
lines.clear()
for name, item in vector['lines'].items():
    key = KEYS[item['key']]
    owner, identifier, payload = follow.split_line(item['text'])
    assert (owner, identifier) == key[:2] and payload[:8] == int(item['timestamp']).to_bytes(8, 'big'), name
    assert follow.signs(key, {'origin': origin, 'size': int(item['size']), 'root': bytes.fromhex(item['rootHex'])}, payload), name
    lines[item['key'], int(item['size']), item['rootHex'], int(item['timestamp'])] = name
assert vector['recordPrefixAscii'] == commit.prefix and vector['readsAfterSignature'] is True


class Run(previous.Run):
    def __init__(self, initial, at, rule=None):
        super().__init__(initial, at, rule)
        self.reads_after = True
        # The sizes that were signed, in the order of the complete signatures, and for each call
        # the place of its last one with the size of the state at that time.
        self.order, self.complete, self.released = [], {}, set()

    def signs(self, kind, key, name, fault, entries, time):
        good = super().signs(kind, key, name, fault, entries, time)
        self.complete[name] = len(self.order), len(entries), len(self.state[0]) if self.state else 0
        self.order.append(len(entries))
        if kind == 'sign':
            self.between[name] = self.state
        return good

    def publish(self, name, fault, entries, time):
        self.released.add(name)
        return super().publish(name, fault, entries, time)

    def against_the_rule(self):
        """What a caller or `publish` got against the rule."""
        names = self.released | {name for name, answer in self.answers.items() if answer.get('checkpoint')}
        given = [self.complete[name] for name in names]
        found = {'late'} if any(stored > size for _, size, stored in given) else set()
        sizes = [size for _, size, _ in sorted(given)]
        return found | ({'order'} if sizes != sorted(sizes) else set())


def described(entries):
    return None if entries is None else {'size': str(len(entries)), 'rootHex': tree(entries)[0].hex()}


def replay(case):
    run = Run(numbered('old', case['initial']), vector['at'])

    def begin(name):
        call = case['calls'][name]
        entries = call.get('as', name)
        if call.get('record'):
            run.records[name] = entries
        if 'repeats' in call:
            run.repeats[name] = run.started[call['repeats']]
        elif call.get('restarts'):
            run.repeats[name] = run.kept[entries]
        run.begin(name, numbered(entries, call['count']), call['keys'])

    for name, call in case['calls'].items():
        if 'repeats' not in call and 'restarts' not in call:
            begin(name)
    for step in case['steps']:
        name, *rest = step.split(' ')
        if name == 'outside':
            run.state = numbered('other', case['initial']), {}
        elif rest == ['start']:
            begin(name)
        else:
            run.play(step)
    answers = {}
    for name in case['calls']:
        answer = answers[name] = run.answers.get(name)
        if answer and answer.get('entries') == commit.UNKNOWN:
            answer['previous'] = described(run.started[name])
    return run, answers


FAULTS = {'read': ['throw'], 'readFile': ['throw', 'missing'], 'replace': ['throw', 'write-then-throw', 'false', 'no-value'],
          'writeFile': ['throw', 'write-then-throw', 'false'], 'sign': ['throw', 'changed'], 'signPrevious': ['throw', 'changed'],
          'publish': ['throw', 'write-then-throw']}


def random_run(source, rule):
    """Up to five calls whose signers are slow, in a random order, and then one without a fault."""
    size = source.choice([None, 1, 254, 255, 300])
    keys = source.choice([['new'], ['new', 'old']])
    run = Run(None if size is None else numbered('old', size), 1000, rule)
    for name in 'abcde'[:source.randint(2, 5)]:
        run.begin(name, numbered(name, source.randint(0, 3)), keys, source.randint(1, 4))
    while run.pending:
        run.now += source.random() < 0.3
        name = source.choice(list(run.pending))
        if run.pending[name][0].startswith('sign') and source.random() < 0.8:
            continue
        if source.random() < 0.02:
            del run.pending[name]
            continue
        run.step(name, source.choice(FAULTS[run.pending[name][0]]) if source.random() < 0.05 else None)
    run.now += 1
    run.begin('last', numbered('last', 1), keys)
    run.finish('last')
    found = run.broken() | run.against_the_rule()
    if not run.answers['last'].get('published'):
        found.add('stuck')
    # A signer can still sign a smaller size after a larger one.
    return found, run.order != sorted(run.order)


def advance(run, name, kind):
    while run.pending[name][0] != kind:
        run.step(name)


def overlap(count, between):
    """How many checkpoints `count` appends publish if each one stores its state before the
    signature of the one before it is complete, and then after one more call without entries.
    `between` puts a call without entries, whose signer is slow too, after each append."""
    run, waiting = Run(numbered('old', 300), 1000), []
    for i in range(count):
        run.begin(f'a{i}', numbered(f'a{i}', 1), ['new'])
        advance(run, f'a{i}', 'sign')
        for name in waiting:
            run.finish(name)
            assert run.answers[name]['checkpoint'] is None and 'code' not in run.answers[name]
        waiting = [f'a{i}']
        if between:
            run.begin(f'n{i}', (), ['new'])
            advance(run, f'n{i}', 'sign')
            waiting.append(f'n{i}')
    # The last append stops before its signature.
    during = len(run.notes)
    run.pending.clear()
    run.begin('last', (), ['new'])
    run.finish('last')
    assert run.answers['last']['published'] and len(run.state[0]) == 300 + count == int(run.answers['last']['size'])
    return during, len(run.notes)


def in_turn(count):
    run = Run(numbered('old', 300), 1000)
    for i in range(count):
        run.begin(f'a{i}', numbered(f'a{i}', 1), ['new'])
        run.finish(f'a{i}')
    return len(run.notes)


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 24
    for case in vector['cases']:
        run, answers = replay(case)
        assert answers == case['answers'], (case['id'], answers, case['answers'])
        assert run.events == case['events'], (case['id'], run.events)
        assert case['expected'] == '_AND_'.join(map(commit.text, answers.values())), case['id']
        assert [[lines[line] for line in note] for _, note in run.notes] == case['published'], case['id']
        assert run.against_the_rule() == set(), (case['id'], run.against_the_rule())
        if 'outside' not in case['steps']:
            assert run.broken() == set(), (case['id'], run.broken())

    RUNS = 5000
    rules = ['the state is not read after the signature', 'the state is read after the first signature only', 'a failed read releases the checkpoint']
    broken, orders = {}, 0
    for rule in (None, *rules):
        source, broken[rule] = random.Random(20261224), {}
        for _ in range(RUNS if rule is None else 1500):
            found, disorder = random_run(source, rule)
            orders += rule is None and disorder
            for kind in found:
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
    assert broken[None] == {}, broken[None]
    assert orders > 500, orders
    for rule in rules:
        assert 'late' in broken[rule], (rule, broken[rule])
    # Appends that always overlap publish nothing, and calls without entries among them do not help.
    assert overlap(200, False) == overlap(200, True) == (0, 1) and in_turn(200) == 200
    print(f"tlog-commit-late-signature vectors verified: {len(vector['cases'])} cases, {len(lines)} lines; {RUNS} random orders keep the property,",
          f'{orders} with a smaller size signed after a larger one; 200 appends that overlap publish 0 checkpoints, and 200 in turn publish 200;', '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
