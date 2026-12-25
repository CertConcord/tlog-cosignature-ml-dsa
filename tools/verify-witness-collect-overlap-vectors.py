#!/usr/bin/env python3
"""Independently check vectors/witness-collect-overlap.json.

The requests, results and checkpoints are derived with the model of
tools/verify-witness-collect-vectors.py. This file then runs collections for several
checkpoints at one witness in random orders. A collection must get its line unless the
witness has signed a larger checkpoint, or has moved more often than the draft allows to a
size that is not above the checkpoint. Clients with one rule left out must break this.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_collect', root / 'tools/verify-witness-collect-vectors.py')
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)
vector = json.loads((root / 'vectors/witness-collect-overlap.json').read_bytes())
# The model takes the tree, the keys and the lines from its own module.
collect.start, collect.skew = vector['at'], vector['maxFutureSkew']
collect.leaf = [collect.sha(f"\0{vector['recordPrefixAscii']}{i}".encode()) for i in range(vector['recordCount'])]
collect.checkpoints = {name: (c['origin'], int(c['size']), bytes.fromhex(c['rootHex'])) for name, c in vector['checkpoints'].items()}
assert collect.checkpoints['twenty'][1:] == (20, collect.merkle(collect.leaf))
collect.vkeys = {name: collect.verifier_text(key) for name, key in vector['keys'].items()}
collect.texts = {name: line['text'] for name, line in vector['lines'].items()}
for name, line in vector['lines'].items():
    key, (key_name, identifier, payload) = collect.shared.verifier_key(collect.vkeys[line['key']].encode(), vector['keys'][name]['role']), collect.split(line['text'])
    assert key[2] == 'ml-dsa-87' and (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == line['timestamp'] == vector['at']
    assert collect.ml_dsa_valid(key, line['checkpoint'], payload), name


def client(size, attempts, rule=None):
    """The requests of one collection to one witness. Each yield is an old size and gets the
    recorded size of a 409, or None if the witness has signed."""
    old = 0
    for request in range(2 if rule == 'two requests' else attempts):
        reported = yield old
        if reported is None:
            return 'ADDED'
        if request == 0 and reported == 0:
            return 'WITNESS_SIZE_ZERO'
        if reported > size:
            return 'WITNESS_AHEAD'
        if reported <= old and rule is None:
            return 'WITNESS_CONFLICT'
        if old == 0 or rule != 'the first reported size is kept':
            old = reported
    return 'WITNESS_CONFLICT'


class Witness:
    """A witness of the pinned text. The check of the old size and the write are one step."""

    def __init__(self, size):
        self.size, self.signed = size, []

    def answer(self, old, size):
        if old != self.size:
            return self.size
        assert size >= old
        self.size = size
        self.signed.append(size)
        return None


class Collection:
    def __init__(self, witness, size, attempts, rule=None):
        self.witness, self.size, self.attempts = witness, size, attempts
        self.requests, self.moves, self.larger, self.result = 0, None, False, None
        self.run = client(size, attempts, rule)
        self.old = next(self.run)

    def step(self, others=()):
        before = self.witness.size
        self.requests += 1
        reply = self.witness.answer(self.old, self.size)
        if self.moves is None:
            # The moves of the witness count from the first 409.
            self.moves = 0
        try:
            self.old = self.run.send(reply)
        except StopIteration as end:
            self.result = end.value
        if self.witness.size != before:
            for other in others:
                if other is not self and other.moves is not None and other.result is None:
                    other.moves += self.witness.size <= other.size
                    other.larger |= self.witness.size > other.size


def random_run(source, rule):
    witness = Witness(source.choice([0, 1, 5, 10]))
    attempts = source.choice([2, 3, 4, 4, 4, 6, 16])
    waiting = [Collection(witness, source.randint(10, 20), attempts, rule) for _ in range(source.randint(2, 7))]
    every, found, late = list(waiting), set(), 0
    while waiting:
        item = source.choice(waiting)
        item.step(every)
        if item.result:
            waiting.remove(item)
            late += item.result == 'ADDED' and item.requests > 2
            if item.result != 'ADDED' and not item.larger and item.moves <= attempts - 2 and not (item.requests == 1 and item.result == 'WITNESS_AHEAD'):
                found.add('no line')
        if item.requests > attempts:
            found.add('too many requests')
    if witness.signed != sorted(witness.signed):
        found.add('a smaller size after a larger one')
    return found, late


def overtaken(count):
    """Each collection is followed by one for a larger size before its last request. The last one has none behind it."""
    witness, lines = Witness(1), 0
    current = Collection(witness, 2, 4)
    current.step()
    for size in range(3, count + 2):
        following = Collection(witness, size, 4)
        following.step()
        # The next collection is signed first, at the size that both have learned.
        behind = Collection(witness, size, 4)
        while behind.result is None:
            behind.step()
        assert behind.result == 'ADDED'
        while current.result is None:
            current.step()
        lines += current.result == 'ADDED'
        current = following
    while current.result is None:
        current.step()
    return lines, current.result


if __name__ == '__main__':
    short = lambda case: case['id'].removeprefix('witness-collect-overlap-')
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 22
    for case in vector['cases']:
        outcome = collect.derive(case)
        assert outcome == collect.stored_result(case), (case['id'], outcome, collect.stored_result(case))
        assert all(len(requests) <= case.get('attempts', 4) for requests in outcome['requests'].values()), case['id']
    changed = lambda rule: {short(case) for case in vector['cases'] if collect.derive(case, change=rule) != collect.stored_result(case)}
    stale = changed('the first reported size is kept')
    assert {'one-smaller-size', 'two-smaller-sizes', 'size-of-the-checkpoint'} <= changed('two requests')
    assert {'one-smaller-size', 'two-smaller-sizes', 'size-of-the-checkpoint'} <= stale and 'two-requests' not in stale
    assert {'same-size-again', 'smaller-size-reported', 'size-of-the-checkpoint-twice'} <= changed('a size that does not grow is asked again')

    RUNS = 5000
    rules = ['two requests', 'the first reported size is kept']
    broken, late = {}, 0
    for rule in (None, *rules):
        source, broken[rule] = random.Random(20261224), {}
        for _ in range(RUNS):
            found, count = random_run(source, rule)
            late += count if rule is None else 0
            for kind in found:
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
    assert broken[None] == {}, broken[None]
    assert late > 500, late
    for rule in rules:
        assert 'no line' in broken[rule], (rule, broken[rule])
    # A witness that reports any size, true or not, never gets more than `attempts` requests.
    source = random.Random(20261224)
    for _ in range(RUNS):
        attempts = source.randint(2, 16)
        run, count = client(20, attempts), 1
        next(run)
        try:
            while True:
                run.send(source.randint(0, 21) if source.random() < 0.5 else min(count, 20))
                count += 1
        except StopIteration:
            assert count <= attempts
    assert overtaken(200) == (0, 'ADDED')
    print(f"witness-collect-overlap vectors verified: {len(vector['cases'])} cases; {RUNS} random orders keep the property, {late} lines after more than two requests;",
          '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
