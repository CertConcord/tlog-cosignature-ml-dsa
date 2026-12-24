#!/usr/bin/env python3
"""Independently check vectors/commit-then-sign.json.

A model of the witness runs the steps of each case and gives the answers, the writes, the
signatures and the notes. The requests are checked with the functions of
tools/verify-add-checkpoint-commit-vectors.py. For each case and for random orders with
faults, all signatures that a signer made must be of consistent trees, the stored state must
cover each one when it is made, no cosignature is released after a read that gives a larger
size, the released sizes must never go down in the order of these reads, and the published
note must never go back. Models with one rule changed must break this property.
"""

import hashlib
import importlib.util
import itertools
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_commit', root / 'tools/verify-add-checkpoint-commit-vectors.py')
commit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(commit)
follow, source, checkpoints, requests = commit.follow, commit.vector, commit.checkpoints, commit.requests
raw = (root / 'vectors/commit-then-sign.json').read_bytes()
vector = json.loads(raw)
for path, expected in vector['sourceVectors'].items():
    assert hashlib.sha256((root / path).read_bytes()).hexdigest() == expected, path
at = source['at']
KINDS = {'witness': 'sign', 'witness-old': 'sign-old'}
SIGNER, WRONG, STORE, BUSY, CLOCK = (f'ADD_CHECKPOINT_{name}' for name in ('SIGNER', 'SIGNER_SIGNATURE', 'STORE', 'BUSY', 'CLOCK'))

prefix = bytes.fromhex(follow.SPKI['ml-dsa-87'][0])
for name, line in vector['lines'].items():
    key, item = vector['keys'][line['key']], checkpoints[line['checkpoint']]
    spki = bytes.fromhex(key['spkiHex'])
    assert spki.startswith(prefix) and len(spki) == len(prefix) + 2592
    identifier = follow.sha(b'certconcord/tlog-ml-dsa-87/v1\n' + key['name'].encode() + b'\n' + spki)[:4]
    owner, hint, payload = follow.split_line(line['text'])
    assert (owner, hint) == (key['name'], identifier) and int.from_bytes(payload[:8], 'big') == int(line['timestamp']), name
    assert commit.signed((key['name'], identifier, 'ml-dsa-87', spki[len(prefix):]), item, payload), name
    assert name == f"{line['checkpoint']}-{line['key']}-{int(line['timestamp']) - at}", name


def report(record):
    item = checkpoints[record['checkpoint']]
    return {'origin': item['origin'], 'size': item['size'], 'rootHex': item['rootHex'], 'timestamp': str(record['timestamp'])}


def origin_of(record):
    return checkpoints[record['checkpoint']]['origin']


class Witness:
    """The store, the signers and all requests of one case."""

    def __init__(self, item, rule=None):
        self.rule, self.now, self.faults = rule, at, set()
        self.states = {checkpoints[name]['origin']: commit.Witness.state(name, time) for name, time in item['initial']}
        self.notes, self.writes, self.signed, self.published, self.calls, self.released = {}, [], [], [], {}, {}
        for name, call in item['requests'].items():
            first = requests[call['request']]['status']
            self.calls[name] = {**call, 'name': name, 'attempts': call.get('attempts', 4), 'next': None if first else 'read', 'made': [], 'complete': False,
                                'answer': {'status': first, 'body': ''} if first else None,
                                'origin': checkpoints[source['requests'][call['request']]['checkpoint']]['origin']}

    def step(self, name, kind, fault=None):
        call = self.calls[name]
        assert call['next'] == kind, (name, kind, call)
        getattr(self, kind.split('-')[0])(call, fault)

    def end(self, call, **answer):
        call.update(answer=answer, next=None)

    def read(self, call, fault):
        if fault == 'throw':
            return self.end(call, code=STORE)
        if call['complete']:
            return self.release(call)
        previous = self.states.get(call['origin'])
        state = previous or {'size': 0, 'rootHex': follow.EMPTY.hex(), 'timestamp': 0}
        if requests[call['request']]['old'] != state['size']:
            return self.end(call, status=409, contentType='text/x.tlog.size', body=f"{state['size']}\n")
        if not commit.extends(call['request'], state):
            return self.end(call, status=422, body='')
        if self.now < state['timestamp']:
            return self.end(call, code=CLOCK)
        target = source['requests'][call['request']]['checkpoint']
        call.update(previous=previous, record=commit.Witness.state(target, self.now), next='replace', keys=['witness', *(['witness-old'] if call.get('bothKeys') else [])])
        if self.rule == 'sign first':
            call['next'] = 'sign'

    def release(self, call):
        """The read after the last signature."""
        state, record = self.states.get(call['origin']), call['record']
        if self.rule != 'no second read':
            if state is None or state['size'] < record['size'] or state['timestamp'] < record['timestamp']:
                return self.end(call, code=STORE)
            if state['size'] > record['size']:
                return self.end(call, status=409, contentType='text/x.tlog.size', body=f"{state['size']}\n")
            if state['rootHex'] != record['rootHex']:
                return self.end(call, code=STORE)
        if state is not None and state['size'] > record['size']:
            self.faults.add('smaller than the state')
        if self.released.get(call['origin'], 0) > record['size']:
            self.faults.add('smaller after larger')
        self.released[call['origin']] = record['size']
        call['next'] = 'publish'
        return None

    def replace(self, call, fault):
        if fault == 'throw':
            return self.end(call, code=STORE)
        if self.states.get(call['origin']) != call['previous']:
            call['attempts'] -= 1
            call.update(next='read', made=[])
            if self.rule == 'sign after a refusal':
                call['next'] = 'sign'
            elif call['attempts'] == 0:
                self.end(call, code=BUSY)
            return None
        self.states[call['origin']] = call['record']
        self.writes.append({'by': call['name'], **report(call['record'])})
        if fault == 'write-then-throw':
            return self.end(call, code=STORE)
        call.update(next='read' if self.rule == 'sign first' else 'sign', complete=self.rule == 'sign first')
        return None

    def sign(self, call, fault):
        key, record = call['keys'][len(call['made'])], call['record']
        if fault != 'fail':
            self.make(call, key, record)
        if fault:
            if self.rule == 'state goes back after a signer fault':
                self.states[call['origin']] = call['previous']
            return self.end(call, code=SIGNER if fault in ('fail', 'sign-then-fail') else WRONG)
        call['made'].append(key)
        done = len(call['made']) == len(call['keys'])
        call['next'] = ('replace' if self.rule == 'sign first' else 'read') if done else KINDS[call['keys'][len(call['made'])]]
        call['complete'] = done and self.rule != 'sign first'
        return None

    def make(self, call, key, record):
        state = self.states.get(call['origin'])
        if state is None or state['size'] < record['size'] or state['timestamp'] < record['timestamp'] or not commit.consistent(state['checkpoint'], record['checkpoint']):
            self.faults.add('not covered')
        if any(origin_of(other) == call['origin'] and not commit.consistent(other['checkpoint'], record['checkpoint']) for _, _, other in self.signed):
            self.faults.add('fork')
        self.signed.append((call['name'], key, record))

    def publish(self, call, fault):
        record, stored = call['record'], False
        if fault != 'throw':
            last = self.notes.get(call['origin'])
            older = last and (last['size'] > record['size'] or last['timestamp'] > record['timestamp'])
            stored = not older or self.rule == 'last note wins'
            if stored:
                if older:
                    self.faults.add('note goes back')
                self.notes[call['origin']] = record
            self.published.append((call, record, stored))
        self.end(call, status=200, lines=[line_id(record, key) for key in call['keys']], noteStored=stored and fault != 'write-then-one')


def line_id(record, key):
    return f"{record['checkpoint']}-{key}-{record['timestamp'] - at}"


def note_hash(call, record):
    lines = ''.join(vector['lines'][line_id(record, key)]['text'] for key in call['keys'])
    return hashlib.sha256((requests[call['request']]['note'] + lines).encode()).hexdigest()


assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 40
used = set()
for case in vector['cases']:
    run = Witness(case)
    for step in case['steps']:
        name, *rest = step.split(' ')
        if name == 'time':
            run.now = int(rest[0])
        else:
            run.step(name, *rest)
        if rest[1:] and rest[1].startswith('other:'):
            used.add(rest[1].removeprefix('other:'))
    answers = {name: call['answer'] or {'waiting': call['next']} for name, call in run.calls.items()}
    assert answers == case['answers'], (case['id'], answers)
    assert case['expected'] == '_AND_'.join(f"WAITING_{answer['waiting']}" if 'waiting' in answer else commit.text(answer) for answer in answers.values()), case['id']
    assert run.writes == case['writes'], case['id']
    assert [{'by': name, 'line': line_id(record, key)} for name, key, record in run.signed] == case['signed'], case['id']
    assert [{'by': call['name'], **report(record), 'noteSha256': note_hash(call, record), 'stored': stored} for call, record, stored in run.published] == case['published'], case['id']
    assert not run.faults, (case['id'], run.faults)
    used |= {item['line'] for item in case['signed']}
assert used == set(vector['lines'])

RUNS = 5000


def random_run(rand, rule):
    names = 'abcd'[:rand.randint(2, 4)]
    run = Witness({'initial': [['n5', at - 60]], 'requests': {name: {'request': rand.choice(commit.POOL), 'attempts': rand.randint(1, 4), 'bothKeys': rand.random() < 0.3} for name in names}}, rule)
    while waiting := [name for name, call in run.calls.items() if call['next']]:
        if rand.random() < 0.3:
            run.now += 1
        name = rand.choice(waiting)
        kind = run.calls[name]['next']
        faults = {'read': ['throw'], 'replace': ['throw', 'write-then-throw'], 'publish': ['throw', 'write-then-one']}.get(kind, ['fail', 'sign-then-fail', 'short'])
        run.step(name, kind, rand.choice(faults) if rand.random() < 0.25 else None)
    return run


broken, made = {}, 0
expected = {
    None: set(),
    'sign first': {'fork', 'not covered'},
    'sign after a refusal': {'fork', 'not covered'},
    'state goes back after a signer fault': {'fork', 'not covered'},
    'no second read': {'smaller than the state', 'smaller after larger'},
    'last note wins': {'note goes back'},
}
for rule, kinds in expected.items():
    rand, broken[rule], released = random.Random(20261224), {}, 0
    for _ in range(RUNS):
        run = random_run(rand, rule)
        released += sum((call['answer'] or {}).get('status') == 200 for call in run.calls.values())
        for kind in run.faults:
            broken[rule][kind] = broken[rule].get(kind, 0) + 1
    assert released > RUNS // 4, (rule, released)
    assert set(broken[rule]) == kinds, (rule, broken[rule])
print(f"commit-then-sign vectors verified: {len(vector['cases'])} cases, {len(vector['lines'])} witness lines; {RUNS} random orders keep the property;",
      '; '.join(f'{rule}: {sum(kinds.values())} faults' for rule, kinds in broken.items() if rule))
