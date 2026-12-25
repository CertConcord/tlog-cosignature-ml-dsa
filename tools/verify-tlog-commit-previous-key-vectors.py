#!/usr/bin/env python3
"""Independently check vectors/tlog-commit-previous-key.json.

The append and its store are the model of tools/verify-tlog-commit-vectors.py. This file adds
the signature step of a log that changes its key, written from sections 5 and 9 of the draft,
and the checks of the two keys. Each stored line is verified. In random orders with faults,
stops and appends between the calls, each checkpoint must have a line of both keys with one
time, no call may publish after a signer has failed, and a later call must succeed. Models
with one rule left out must break this.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_tlog_commit', root / 'tools/verify-tlog-commit-vectors.py')
commit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(commit)
follow, shared, sha, tree, refuse, Fault = commit.follow, commit.shared, commit.sha, commit.tree, commit.refuse, commit.Fault
vector = json.loads((root / 'vectors/tlog-commit-previous-key.json').read_bytes())
origin = vector['origin']
sources = {}
for path, digest in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert sha(data).hex() == digest, path
    sources[path] = json.loads(data)


def key_of(name, value):
    """The key of a log line (section 4), from the SPKI: name, key ID, algorithm and raw key."""
    data = bytes.fromhex(value['spkiHex'])
    for algorithm, (start, kind) in follow.SPKI.items():
        if data.startswith(bytes.fromhex(start)):
            raw = data[len(start) // 2:]
            return name, sha(name.encode() + b'\n' + kind + raw)[:4], algorithm, raw
    raise AssertionError('algorithm')


KEYS = {name: key_of(origin, value) for name, value in vector['keys'].items()}
assert {key[2] for key in KEYS.values()} == {'ml-dsa-87'} and len({key[1] for key in KEYS.values()}) == 2
lines = {}
for name, item in vector['lines'].items():
    key = KEYS[item['key']]
    owner, identifier, payload = follow.split_line(item['text'])
    assert (owner, identifier) == key[:2] and payload[:8] == int(item['timestamp']).to_bytes(8, 'big'), name
    assert follow.signs(key, {'origin': origin, 'size': int(item['size']), 'root': bytes.fromhex(item['rootHex'])}, payload), name
    lines[item['key'], int(item['size']), item['rootHex'], int(item['timestamp'])] = name


class Run(commit.Run):
    """`keys` has the keys of each call: the one of `publicKey` and then that of `previousKey`."""

    def __init__(self, initial, at, rule=None):
        self.keys, self.made, self.notes = {}, {}, []
        super().__init__(initial, {}, at, rule)

    def begin(self, name, added, keys, attempts=4):
        self.keys[name] = keys
        self.start(name, added, attempts)

    def sign_checkpoint(self, name, entries, time, committed, size):
        made = self.made[name] = []
        for kind, key in zip(('sign', 'signPrevious'), self.keys[name]):
            if self.rule == 'each key reads the clock' and made:
                time = self.now
            try:
                good = yield kind, entries, time
            except Fault:
                good = None
            if not good and self.rule == 'the line of a failed old key is left out' and made:
                break
            if good is None:
                refuse('TLOG_COMMIT_SIGNER', committed, size)
            if not good:
                refuse('TLOG_COMMIT_SIGNATURE', committed, size)
            made.append((key, len(entries), tree(entries)[0].hex(), time))
            if self.rule == 'the first line is published at once' and len(made) == 1:
                try:
                    yield 'publish', entries, time
                except Fault:
                    pass
        return [lines.get(line) for line in made]

    def signs(self, kind, key, name, fault, entries, time):
        if fault == 'throw':
            raise Fault
        self.events.append(f'{name} {kind} {lines.get((key, len(entries), tree(entries)[0].hex(), time))}')
        self.signed.append(entries)
        if any(self.files.get(path) != data for path, data in tree(entries)[1].items()):
            self.found.add('unreadable')
        return fault is None

    def sign(self, name, fault, entries, time):
        return self.signs('sign', self.keys[name][0], name, fault, entries, time)

    def signPrevious(self, name, fault, entries, time):
        return self.signs('signPrevious', self.keys[name][1], name, fault, entries, time)

    def publish(self, name, fault, entries, time):
        count = len(self.events)
        try:
            return super().publish(name, fault, entries, time)
        finally:
            if len(self.events) > count:
                self.notes.append((name, tuple(self.made[name])))

    def broken_keys(self):
        """The parts of the property of section 5 that this run breaks."""
        found, public = self.broken(), {}
        returned = [tuple(self.made[name]) for name, answer in self.answers.items() if answer and answer.get('checkpoint')]
        for note in [*(note for _, note in self.notes), *returned]:
            if [line[0] for line in note] != ['new', 'old']:
                found.add('one line')
            if len({line[3] for line in note}) > 1:
                found.add('two times')
        for name, note in self.notes:
            public.setdefault(note[0][1:3], set()).update(line[0] for line in note)
            if self.answers.get(name) and self.answers[name].get('code') in ('TLOG_COMMIT_SIGNER', 'TLOG_COMMIT_SIGNATURE'):
                found.add('published after a failure')
        # A reader with one key cannot use a size that never got a line of that key.
        if any(keys != {'new', 'old'} for keys in public.values()):
            found.add('size without a key')
        return found


assert vector['recordPrefixAscii'] == commit.prefix
numbered = commit.numbered


def settings_case(case):
    """The checks of the two keys. A call that passes them reads the store, which fails here."""
    new, old = (key_of(case['origin'], (sources[item['vector']] if 'vector' in item else vector)['keys'][item['key']])
                for item in (case['publicKey'], case['previousKey']))
    good = new[2] == old[2] == 'ml-dsa-87' and new[3] != old[3] and new[1] != old[1]
    return ('TLOG_COMMIT_READ' if good else 'TLOG_COMMIT_SETTINGS') + '_NOT_COMMITTED', ['read'] if good else []


def random_run(source, rule):
    """Up to four calls of a log that changes its key, in a random order, and then one without a fault."""
    size = source.choice([None, 1, 254, 255, 300])
    run = Run(None if size is None else numbered('old', size), 1000, rule)
    for name in 'abcd'[:source.randint(2, 4)]:
        keys = [source.choice(['new', 'old'])] if rule == 'one key in each call' else ['new', 'old']
        run.begin(name, numbered(name, source.randint(0, 3)), keys, source.randint(1, 4))
    faults = {'read': ['throw'], 'readFile': ['throw', 'missing'], 'replace': ['throw', 'write-then-throw', 'false', 'no-value'],
              'writeFile': ['throw', 'write-then-throw', 'false'], 'sign': ['throw', 'changed'], 'signPrevious': ['throw', 'changed'],
              'publish': ['throw', 'write-then-throw']}
    between = False
    while run.pending:
        run.now += source.random() < 0.3
        name = source.choice(list(run.pending))
        if source.random() < 0.03:
            del run.pending[name]
            continue
        kind = run.pending[name][0]
        waiting = [other for other in run.pending if other != name and run.pending[other][0] == 'signPrevious']
        run.step(name, source.choice(faults[kind]) if source.random() < 0.08 else None)
        # A larger state is stored while another call has the signature of the first key only.
        between |= bool(waiting) and kind == 'replace' and any(len(run.state[0]) > run.made[other][0][1] for other in waiting if run.state)
    run.now += 1
    run.begin('last', numbered('last', 1), ['new', 'old'])
    run.finish('last')
    if not run.answers['last'].get('published'):
        run.found.add('stuck')
    return run, between


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 34
    settings = 0
    for case in vector['cases']:
        if 'steps' not in case:
            assert (case['expected'], case['calls']) == settings_case(case), case['id']
            settings += 1
            continue
        run = Run(None if case['initial'] is None else numbered('old', case['initial']), vector['at'])
        for name, call in case['calls'].items():
            run.begin(name, numbered(name, call['count']), call['keys'])
        for step in case['steps']:
            if step.startswith('time '):
                run.now = int(step.split(' ')[1])
            else:
                run.play(step)
        answers = {name: run.answers.get(name) for name in case['calls']}
        assert answers == case['answers'], (case['id'], answers, case['answers'])
        assert run.events == case['events'], (case['id'], run.events)
        assert case['expected'] == '_AND_'.join(map(commit.text, answers.values())), case['id']
        assert [[lines[line] for line in note] for _, note in run.notes] == case['published'], case['id']
        whole = all(call['keys'] == ['new', 'old'] for call in case['calls'].values())
        assert (run.broken_keys() == set()) == whole and run.broken() == set(), (case['id'], run.broken_keys())
    assert settings == 5

    RUNS = 5000
    rules = {'one key in each call': {'one line', 'size without a key'}, 'the first line is published at once': {'one line', 'published after a failure'},
             'the line of a failed old key is left out': {'one line', 'size without a key'}, 'each key reads the clock': {'two times'}}
    broken, orders = {}, 0
    for rule in (None, *rules):
        source, broken[rule], signed = random.Random(20261224), {}, 0
        for _ in range(RUNS if rule is None else 1000):
            run, between = random_run(source, rule)
            signed += len(run.signed)
            orders += rule is None and between
            for kind in run.broken_keys():
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
        assert signed > 1000, (rule, signed)
    assert broken[None] == {}, broken[None]
    assert orders > 100, orders
    for rule, kinds in rules.items():
        assert kinds <= broken[rule].keys(), (rule, broken[rule])
    print(f"tlog-commit-previous-key vectors verified: {len(vector['cases'])} cases, {len(lines)} lines; {RUNS} random orders keep the property,",
          f'{orders} with a larger state between two signatures;', '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
