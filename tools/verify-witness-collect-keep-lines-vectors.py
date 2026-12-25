#!/usr/bin/env python3
"""Independently check vectors/witness-collect-keep-lines.json.

The requests, results and checkpoints are derived with the model of
tools/verify-witness-collect-vectors.py. This file then runs series of calls in which each
one gets the note of the one before. Witnesses fail, or answer with bad lines or lines of
later times. No line may be lost, no bad line may be added, and the quorum of all witnesses
must be met when each has answered once. Clients with one rule left out must break this.
"""

import hashlib
import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_collect', root / 'tools/verify-witness-collect-vectors.py')
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)
vector = json.loads((root / 'vectors/witness-collect-keep-lines.json').read_bytes())
for path, expected in vector['sourceVectors'].items():
    assert hashlib.sha256((root / path).read_bytes()).hexdigest() == expected, path
# The model takes the tree, the keys and the lines from its own module.
collect.start, collect.skew = vector['at'], vector['maxFutureSkew']
collect.vkeys.update({name: collect.verifier_text(key) for name, key in vector['keys'].items()})
collect.texts.update({name: line['text'] for name, line in vector['lines'].items()})
for name, line in vector['lines'].items():
    key, (key_name, identifier, payload) = collect.shared.verifier_key(collect.vkeys[line['key']].encode(), 'witness'), collect.split(line['text'])
    assert key[2] == 'ml-dsa-87' and (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == line['timestamp']
    assert collect.ml_dsa_valid(key, line['checkpoint'], payload) != line.get('damaged', False), name

SKEW = 30


def call(note, now, answers, rule=None):
    """One call of a collection. A line is (time, valid). Returns the new note."""
    if rule == 'each call starts again':
        note = {}
    assert all(valid for _, valid in note.values())
    result = dict(note)
    for name, answer in answers.items():
        waiting = name in note and note[name][0] > now + SKEW
        if name in note and not waiting:
            continue
        if rule == 'a line of a later time is dropped' and waiting:
            del result[name]
        if answer is None:
            continue
        time, valid = answer
        if time <= now + SKEW and (valid or rule == 'a response is not verified'):
            result[name] = answer
    return result


def random_series(source, rule):
    names, now, found = ['a', 'b', 'c', 'd'][:source.randint(2, 4)], 1000, set()
    # The first note can come from a process with another clock.
    note = {name: (now + source.randint(0, 90), True) for name in names if source.random() < 0.2}
    answered = {name for name, (time, _) in note.items() if time <= now + SKEW}
    for _ in range(12):
        answers = {}
        for name in names:
            kind = source.choice(['none', 'none', 'bad', 'later', 'good'])
            answers[name] = {'none': None, 'bad': (now, False), 'later': (now + SKEW + source.randint(1, 60), True), 'good': (now + source.randint(-5, SKEW), True)}[kind]
            if kind == 'good':
                answered.add(name)
        following = call(note, now, answers, rule)
        if not set(note) <= set(following):
            found.add('a line is lost')
        if not all(valid for _, valid in following.values()):
            found.add('a bad line')
            break
        if answered == set(names) and not all(name in following and following[name][0] <= now + SKEW for name in names):
            found.add('no quorum')
        note, now = following, now + source.randint(0, 20)
    return found


if __name__ == '__main__':
    short = lambda case: case['id'].removeprefix('witness-collect-keep-lines-')
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 33
    for case in vector['cases']:
        outcome = collect.derive(case)
        assert outcome == collect.stored_result(case), (case['id'], outcome, collect.stored_result(case))
    changed = lambda rule: {short(case) for case in vector['cases'] if collect.derive(case, change=rule) != collect.stored_result(case)}
    controls = {rule: changed(rule) for rule in ('every witness is asked', 'a future line is kept', 'a new line is always appended')}
    assert {'one-line-stays', 'all-lines-stay', 'mldsa44-line-stays', 'one-of-two-keys-at-one-url', 'line-without-url-stays'} <= controls['every witness is asked']
    assert controls['a future line is kept'] == {short(case) for case in vector['cases'] if 'future' in short(case)}
    assert controls['a new line is always appended'] == {'future-line-is-replaced', 'mldsa44-future-line-is-replaced', 'future-line-is-replaced-without-a-free-line'}

    RUNS, broken = 5000, {}
    faults = {None: set(), 'each call starts again': {'a line is lost', 'no quorum'}, 'a line of a later time is dropped': {'a line is lost'}, 'a response is not verified': {'a bad line'}}
    for rule, expected in faults.items():
        source, broken[rule] = random.Random(20261224), {}
        for _ in range(RUNS):
            for kind in random_series(source, rule):
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
        assert expected <= set(broken[rule]) and (rule is not None or not broken[rule]), (rule, broken[rule])
    print(f"witness-collect-keep-lines vectors verified: {len(vector['cases'])} cases; {RUNS} random series keep the property;",
          '; '.join(f'{rule}: {found}' for rule, found in broken.items() if rule))
