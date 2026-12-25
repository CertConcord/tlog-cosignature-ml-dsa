#!/usr/bin/env python3
"""Independently check vectors/tlog-commit-removed-file.json.

The append is the model of tools/verify-tlog-commit-vectors.py, and the files that can be
removed are those of tools/verify-tlog-removable-files-vectors.py. This file replays the
cases, and then runs calls that overlap in random orders, with faults and stops, while the
log removes files. No call may report a missing file, and the partial files of the state and
of each signed tree that is not smaller than the published one must stay. Models with one
rule changed must break this.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), root / f'tools/{name}-vectors.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


previous, files = load('verify-tlog-commit-previous-key'), load('verify-tlog-removable-files')
commit, follow, tree, numbered = previous.commit, previous.follow, previous.tree, previous.numbered
vector = json.loads((root / 'vectors/tlog-commit-removed-file.json').read_bytes())
origin = vector['origin']
KEYS = {name: previous.key_of(origin, value) for name, value in vector['keys'].items()}
assert [key[2] for key in KEYS.values()] == ['ml-dsa-87']
# The model takes the names of the lines from its own module.
lines = previous.lines
lines.clear()
for name, item in vector['lines'].items():
    key = KEYS[item['key']]
    owner, identifier, payload = follow.split_line(item['text'])
    assert (owner, identifier) == key[:2] and payload[:8] == int(item['timestamp']).to_bytes(8, 'big'), name
    assert follow.signs(key, {'origin': origin, 'size': int(item['size']), 'root': bytes.fromhex(item['rootHex'])}, payload), name
    lines[item['key'], int(item['size']), item['rootHex'], int(item['timestamp'])] = name
assert vector['recordPrefixAscii'] == commit.prefix and vector['readsAfterSignature'] is vector['readsAfterMissingFile'] is True


class Run(previous.Run):
    def __init__(self, initial, at, rule=None):
        super().__init__(initial, at, rule)
        self.reads_after = self.reads_missing = True
        self.published, self.removed, self.again = (len(initial or ()), 0), 0, 0

    def read(self, name, fault):
        self.again += name in self.missed
        return super().read(name, fault)

    def remove(self):
        size = len(self.state[0]) if self.rule == 'files are removed by the size of the state' else self.published[0]
        code, paths = files.removable(size, list(self.files))
        assert code == 'VALID'
        for path in paths:
            del self.files[path]
        self.removed += len(paths)

    def broken(self):
        """What breaks the property. A reader of an older tree can use a full file."""
        found = super().broken() - {'unreadable'}
        for entries in {*self.signed}:
            for path, data in tree(entries)[1].items():
                full = self.files.get(path.partition('.p/')[0]) if len(entries) < self.published[0] else None
                if self.files.get(path, data if full else None) != data:
                    found.add('unreadable')
        if self.state and not self.state[1] and any(path not in self.files for path in commit.partial(self.state[0])):
            found.add('no append')
        # After a restore the log continues from its largest signed checkpoint.
        if any(path not in self.files for entries in self.signed if len(entries) >= self.published[0] for path in commit.partial(entries)):
            found.add('no restore')
        if any(answer.get('code') == 'TLOG_TILES_MISSING' for answer in self.answers.values()):
            found.add('missing')
        return found


def described(entries):
    return None if entries is None else {'size': str(len(entries)), 'rootHex': tree(entries)[0].hex()}


def replay(case):
    run = Run(numbered('old', case['initial']), vector['at'])

    def begin(name):
        call = case['calls'][name]
        if call.get('record'):
            run.records[name] = name
        if 'repeats' in call:
            run.repeats[name] = run.started[call['repeats']]
        run.begin(name, numbered(call.get('as', name), call['count']), call['keys'], call.get('attempts', 4))

    for name, call in case['calls'].items():
        if 'repeats' not in call:
            begin(name)
    for step in case['steps']:
        name, *rest = step.split(' ')
        if name == 'remove':
            del run.files[rest[0]]
        elif name == 'change':
            run.files[rest[0]] = bytes([run.files[rest[0]][0] ^ 1]) + run.files[rest[0]][1:]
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


FAULTS = {'read': ['throw'], 'readFile': ['throw'], 'replace': ['throw', 'write-then-throw', 'false'], 'writeFile': ['throw', 'write-then-throw', 'false'],
          'sign': ['throw'], 'publish': ['throw', 'write-then-throw']}


def random_run(source, rule):
    size = source.choice([1, 249, 254, 255, 300, 506, 511])
    run = Run(numbered('old', size), 1000, rule)
    for name in 'abcde'[:source.randint(2, 5)]:
        run.begin(name, numbered(name, source.choice([0, 1, 2, 7, 260])), ['new'], source.randint(1, 8))
    found = set()
    while run.pending:
        run.now += source.random() < 0.3
        name = source.choice(list(run.pending))
        # Call a is slow when it reads files, so that others can finish before it.
        if name == 'a' and run.pending[name][0] == 'readFile' and len(run.pending) > 1 and source.random() < 0.97:
            continue
        if source.random() < 0.01:
            del run.pending[name]
            continue
        run.step(name, source.choice(FAULTS[run.pending[name][0]]) if source.random() < 0.02 else None)
        if source.random() < 0.3:
            run.remove()
            found |= run.broken()
    run.now += 1
    run.begin('last', numbered('last', 1), ['new'])
    run.finish('last')
    run.remove()
    found |= run.broken()
    if not run.answers['last'].get('published'):
        found.add('stuck')
    return found, run.removed, run.again


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 36
    for case in vector['cases']:
        run, answers = replay(case)
        assert answers == case['answers'], (case['id'], answers, case['answers'])
        assert run.events == case['events'], (case['id'], run.events)
        assert case['expected'] == '_AND_'.join(map(commit.text, answers.values())), case['id']
        assert [[lines[line] for line in note] for _, note in run.notes] == case['published'], case['id']
        # Files that are written again after their removal have the same bytes.
        assert all(len(data) == 1 for data in run.contents.values()), case['id']

    RUNS = 3000
    rules = {'the state is not read after a missing file': 'missing', 'files are removed by the size of the state': 'no restore'}
    broken, removed, repeated = {}, 0, 0
    for rule in (None, *rules):
        source, broken[rule] = random.Random(20261224), {}
        for _ in range(RUNS if rule is None else 1000):
            found, count, again = random_run(source, rule)
            if rule is None:
                removed, repeated = removed + count, repeated + again
            for kind in found:
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
    assert broken[None] == {}, broken[None]
    assert removed > 1000 and repeated > 100, (removed, repeated)
    for rule, kind in rules.items():
        assert kind in broken[rule], (rule, broken[rule])
    print(f"tlog-commit-removed-file vectors verified: {len(vector['cases'])} cases, {len(lines)} lines; {RUNS} random orders keep the property, {removed} files removed, {repeated} reads after a missing file;",
          '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
