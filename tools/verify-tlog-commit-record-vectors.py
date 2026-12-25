#!/usr/bin/env python3
"""Independently check vectors/tlog-commit-record.json.

The append, its repetition and the store are the models of the two verifiers that are loaded
below. This file replays the cases, and then lets two processes stop at any operation and start
again from the state that they recorded last, among other appends, faults and late writes. Each
process must add its entries at most once, and its last answer must be right. Models with one
rule left out must break this.
"""

import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_repeat', root / 'tools/verify-tlog-commit-repeat-vectors.py')
repeat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repeat)
commit, follow, shared, sha, numbered = repeat.commit, repeat.follow, repeat.shared, repeat.sha, repeat.numbered
vector = json.loads((root / 'vectors/tlog-commit-record.json').read_bytes())
origin = vector['origin']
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
assert vector['recordPrefixAscii'] == commit.prefix


def replay(case):
    run = repeat.Run(None if case['initial'] is None else numbered('old', case['initial']), vector['at'])

    def begin(name):
        call, given = case['calls'][name], {}
        entries = call.get('as', name)
        if call.get('record'):
            run.records[name] = entries
        if 'repeats' in call:
            given['previous'] = run.started[call['repeats']]
        elif call.get('restarts') and entries in run.kept:
            given['previous'] = run.kept[entries]
        run.begin(name, numbered(entries, call['count']), call.get('attempts', 4), **given)

    for name, call in case['calls'].items():
        if 'repeats' not in call and 'restarts' not in call:
            begin(name)
    for step in case['steps']:
        name, *rest = step.split(' ')
        if rest == ['start']:
            begin(name)
        elif rest == ['late']:
            run.settle(name)
        else:
            run.play(step)
    answers = {}
    for name in case['calls']:
        answer = answers[name] = run.answers.get(name)
        if answer and answer.get('entries') == commit.UNKNOWN:
            answer['previous'] = repeat.described(run.started[name])
    return run, answers


FAULTS = {**repeat.FAULTS, 'record': ['throw', 'write-then-throw', 'false', 'no-value', 'write-then-one']}


def random_run(source, rule):
    """Two processes that stop and start again until they have an answer, among other appends."""
    size = source.choice([None, 1, 254, 255, 300])
    run = repeat.Run(None if size is None else numbered('old', size), 1000, rule)
    series = {name: {'entries': numbered(name, source.randint(1, 3)), 'calls': [], 'open': True, 'error': None, 'stops': 0} for name in 'ab'}

    def begin(owner):
        """A process has the state that it recorded, and without `record` that of the last error."""
        item = series[owner]
        name = f"{owner}{len(item['calls'])}"
        item['calls'].append(name)
        given = {}
        if rule == 'nothing is recorded':
            if item['error']:
                given['previous'] = run.started[item['error']]
        else:
            run.records[name] = owner
            if owner in run.kept:
                given['previous'] = run.kept[owner]
        run.begin(name, item['entries'], source.randint(1, 4), **given)

    for owner in series:
        begin(owner)
    for name in 'cdef':
        run.begin(name, numbered(name, source.randint(0, 3)))
    calm = 0
    while run.pending or any(item['open'] for item in series.values()):
        calm += 1
        run.now += source.random() < 0.3
        if run.late and source.random() < 0.1:
            run.settle(source.choice(list(run.late)))
        for owner, item in series.items():
            last = item['calls'][-1]
            if not item['open']:
                continue
            if last in run.answers:
                if run.answers[last].get('entries') == commit.UNKNOWN:
                    item['error'] = last
                    if source.random() < 0.3:
                        begin(owner)
                else:
                    item['open'] = False
            elif item['stops'] < 4 and source.random() < 0.06:
                item['stops'] += 1
                if rule != 'the old process goes on':
                    del run.pending[last]
                begin(owner)
        if not run.pending:
            continue
        name = source.choice(list(run.pending))
        run.step(name, source.choice(FAULTS[run.pending[name][0]]) if calm < 400 and source.random() < 0.08 else None)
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
        count, answer = repeat.times(log, item['entries']), run.answers[item['calls'][-1]]
        if count > 1:
            found.add('twice')
        elif count != (0 if answer.get('entries') == commit.NOT else 1):
            found.add('wrong answer')
    return found, sum(item['stops'] for item in series.values())


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 24
    for case in vector['cases']:
        run, answers = replay(case)
        assert answers == case['answers'], (case['id'], answers, case['answers'])
        assert run.events == case['events'], (case['id'], run.events)
        assert case['expected'] == '_AND_'.join(map(commit.text, answers.values())), case['id']
        assert run.broken() - {'count'} == set(), (case['id'], run.broken())
        twice = case['id'].endswith(('-without-a-record', '-goes-on'))
        assert repeat.times(run.state[0], numbered('a', 3)) == (2 if twice else 0 if case['id'].endswith(('no-entries', 'not-found')) else 1), case['id']

    RUNS = 5000
    rules = ['nothing is recorded', 'only the first state is recorded', 'the state is recorded after the write', 'a failed record is ignored', 'the old process goes on']
    broken, stops = {}, 0
    for rule in (None, *rules):
        source, broken[rule] = random.Random(20261224), {}
        for _ in range(RUNS if rule is None else 1500):
            found, count = random_run(source, rule)
            stops += count if rule is None else 0
            for kind in found:
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
    assert broken[None] == {}, broken[None]
    assert stops > 1000, stops
    for rule in rules:
        assert 'twice' in broken[rule], (rule, broken[rule])
    print(f"tlog-commit-record vectors verified: {len(vector['cases'])} cases, {len(checkpoints)} checkpoints; {RUNS} random orders keep the property with {stops} stops;",
          '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
