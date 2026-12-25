#!/usr/bin/env python3
"""Independently check vectors/tlog-commit-repeat.json.

The append and its store are the model of tools/verify-tlog-commit-vectors.py, whose states
hold the entries themselves. This file replays the cases, and then lets callers repeat their
calls in random orders with other appends, faults, stops and writes that take effect after
their call has failed. A series of calls for some entries must add them at most once, and its
last answer must be right. Callers and models with one rule left out must break this.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_tlog_commit', root / 'tools/verify-tlog-commit-vectors.py')
commit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(commit)
follow, shared, sha, tree = commit.follow, commit.shared, commit.sha, commit.tree
vector = json.loads((root / 'vectors/tlog-commit-repeat.json').read_bytes())
origin, prefix = vector['origin'], vector['recordPrefixAscii']
start, kind = follow.SPKI['ml-dsa-87']
raw = bytes.fromhex(vector['key']['spkiHex'])
assert raw.startswith(bytes.fromhex(start)) and len(raw) == len(start) // 2 + 2592
raw = raw[len(start) // 2:]
KEY = origin, sha(origin.encode() + b'\n' + kind + raw)[:4], 'ml-dsa-87', raw
checkpoints = {}
for name, item in vector['checkpoints'].items():
    body, _, line = item['text'].partition('\n\n')
    first, size, node = body.split('\n')
    owner, identifier, payload = follow.split_line(line)
    assert (first, size, shared.strict_base64(node).hex(), owner, identifier) == (origin, item['size'], item['rootHex'], *KEY[:2]), name
    assert payload[:8] == int(item['timestamp']).to_bytes(8, 'big'), name
    assert follow.signs(KEY, {'origin': origin, 'size': int(size), 'root': bytes.fromhex(item['rootHex'])}, payload), name
    checkpoints[int(size), item['rootHex'], int(item['timestamp'])] = name
# The model takes the names of the checkpoints from its own module.
commit.checkpoints.clear()
commit.checkpoints.update(checkpoints)
assert prefix == commit.prefix
numbered = commit.numbered


class Run(commit.Run):
    def __init__(self, initial, at, rule=None):
        super().__init__(initial, {}, at, rule)

    def begin(self, name, added, attempts=4, **repeats):
        """`previous` is the state that the call to repeat started from, or None."""
        if repeats:
            self.repeats[name] = repeats['previous']
        self.start(name, added, attempts)

    def replace(self, name, fault, previous, state):
        if self.rule != 'the write does not compare':
            return super().replace(name, fault, previous, state)

        def action():
            self.state = state
            return True
        return self.change(fault, action, name)

    def settle(self, name):
        """The write of a failed call takes effect now if the state is still the one it expects."""
        self.late.pop(name)()


def described(entries):
    return None if entries is None else {'size': str(len(entries)), 'rootHex': tree(entries)[0].hex()}


def entries_of(case, name):
    call = case['calls'][name]
    entries = list(numbered(call.get('as', name), call['count']))
    if 'changed' in call:
        entries[call['changed']] += b'x'
    return tuple(entries)


def replay(case):
    run = Run(None if case['initial'] is None else numbered('old', case['initial']), vector['at'])

    def begin(name):
        call, repeats = case['calls'][name], {}
        if 'previous' in call:
            size = int(call['previous']['size'])
            repeats['previous'] = next(entries for entries in (numbered(tree_name, size) for tree_name in ('old', 'other')) if described(entries) == call['previous'])
        elif 'repeats' in call:
            repeats['previous'] = run.started[call['repeats']]
        run.begin(name, entries_of(case, name), call.get('attempts', 4), **repeats)

    for name, call in case['calls'].items():
        if 'repeats' not in call:
            begin(name)
    for step in case['steps']:
        name, *rest = step.split(' ')
        if name == 'change':
            data, place = bytearray(run.files[rest[0]]), int(rest[1]) if len(rest) > 1 else 0
            data[place] ^= 1
            run.files[rest[0]] = bytes(data)
        elif name == 'remove':
            del run.files[rest[0]]
        elif rest == ['start']:
            begin(name)
        elif rest == ['late']:
            run.settle(name)
        else:
            run.play(step)
    answers = {}
    for name in case['calls']:
        answer = answers[name] = run.answers.get(name)
        if answer and answer.get('entries') == commit.UNKNOWN:
            answer['previous'] = described(run.started[name])
    return run, answers


def times(log, entries):
    return sum(log[at:at + len(entries)] == entries for at in range(len(log) - len(entries) + 1))


FAULTS = {'read': ['throw'], 'readFile': ['throw', 'missing'], 'replace': ['throw', 'write-then-throw', 'late', 'late', 'false', 'no-value'],
          'writeFile': ['throw', 'write-then-throw', 'false'], 'sign': ['throw', 'changed'], 'publish': ['throw', 'write-then-throw']}


def random_run(source, rule):
    """Two callers that repeat a call until its answer is known, among other appends."""
    size = source.choice([None, 1, 254, 255, 300])
    run = Run(None if size is None else numbered('old', size), 1000, rule)
    series = {name: {'entries': numbered(name, source.randint(1, 3)), 'calls': [name], 'open': True, 'stopped': False} for name in 'ab'}
    for name, item in series.items():
        run.begin(name, item['entries'], source.randint(1, 4))
    for name in 'cd':
        # Another append can have the first entries of a caller and another last one.
        own = series[source.choice('ab')]['entries']
        part = source.choice([own[:-1], own[:1]]) if len(own) > 1 else ()
        run.begin(name, part + numbered(name, source.randint(0 if not part else 1, 3)))
    after_read = calm = 0

    def go_on(item):
        """What a caller does after an answer."""
        last = item['calls'][-1]
        if not item['open'] or last in run.pending or last not in run.answers:
            return
        answer = run.answers[last]
        if answer.get('entries') != commit.UNKNOWN:
            item['open'] = False
            return
        name = f"{item['calls'][0]}{len(item['calls'])}"
        item['calls'].append(name)
        previous, attempts = run.started[last], source.randint(1, 4)
        if rule == 'the caller looks at the size only' and len(run.state[0] if run.state else ()) != len(previous or ()):
            item['open'], run.answers[name] = False, {}
        elif rule in ('the call is repeated without the setting', 'the caller looks at the size only'):
            run.started[name] = previous
            run.begin(name, item['entries'], attempts)
        else:
            run.begin(name, item['entries'], attempts, previous=previous)

    while run.pending or any(item['open'] and not item['stopped'] for item in series.values()):
        calm += 1
        run.now += source.random() < 0.3
        if run.late and source.random() < 0.1:
            before = run.state
            run.settle(source.choice(list(run.late)))
            waiting = {item['calls'][-1] for item in series.values()} & run.pending.keys()
            after_read += run.state is not before and any(name in run.repeats and run.pending[name][0] in ('readFile', 'replace') for name in waiting)
        for item in series.values():
            if not item['stopped'] and source.random() < 0.3:
                go_on(item)
        if not run.pending:
            continue
        name = source.choice(list(run.pending))
        if source.random() < 0.01:
            del run.pending[name]
            for item in series.values():
                item['stopped'] |= item['calls'][-1] == name
            continue
        kind = run.pending[name][0]
        run.step(name, source.choice(FAULTS[kind]) if calm < 400 and source.random() < 0.12 else None)
    for name in list(run.late):
        run.settle(name)
    run.now += 1
    run.begin('last', numbered('last', 1))
    run.finish('last')
    found = run.broken() - {'count'}
    if not run.answers['last'].get('published'):
        found.add('stuck')
    log = run.state[0]
    for item in series.values():
        count, answer = times(log, item['entries']), run.answers.get(item['calls'][-1])
        if count > 1:
            found.add('twice')
        if not item['stopped'] and count != (0 if answer.get('entries') == commit.NOT else 1):
            found.add('wrong answer')
    return found, len(run.repeats), after_read


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 36
    for case in vector['cases']:
        run, answers = replay(case)
        for name, expected in case['answers'].items():
            # The vector also names the place of a changed entry.
            expected = {key: value for key, value in expected.items() if key != 'index'} if expected else expected
            assert answers[name] == expected, (case['id'], name, answers[name], expected)
        assert run.events == case['events'], (case['id'], run.events)
        assert case['expected'] == '_AND_'.join(map(commit.text, answers.values())), case['id']
        if not any(step.startswith(('change ', 'remove ')) for step in case['steps']):
            assert run.broken() - {'count'} == set(), (case['id'], run.broken())

    RUNS = 5000
    rules = {'the call is repeated without the setting': {'twice'}, 'the caller looks at the size only': {'twice', 'wrong answer'},
             'an open question is a no': {'wrong answer'}, 'only the first entry is compared': {'wrong answer'}, 'the write does not compare': {'wrong answer', 'fork'}}
    broken, repeated, orders = {}, 0, 0
    for rule in (None, *rules):
        source, broken[rule] = random.Random(20261224), {}
        for _ in range(RUNS if rule in (None, 'the caller looks at the size only') else 1500):
            found, repeats, after_read = random_run(source, rule)
            if rule is None:
                repeated, orders = repeated + repeats, orders + after_read
            for kind in found:
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
    assert broken[None] == {}, broken[None]
    assert repeated > 1000 and orders > 20, (repeated, orders)
    for rule, kinds in rules.items():
        assert kinds <= broken[rule].keys(), (rule, broken[rule])
    print(f"tlog-commit-repeat vectors verified: {len(vector['cases'])} cases, {len(checkpoints)} checkpoints; {RUNS} random orders keep the property,",
          f'{repeated} repeated calls, {orders} late writes after a repeated call has read;', '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
