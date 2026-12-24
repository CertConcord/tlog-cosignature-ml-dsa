#!/usr/bin/env python3
"""Independently check vectors/add-checkpoint-commit.json.

A model of the witness runs the steps of each case and gives the answers, the signer calls
and the writes. The requests, proofs and signatures are checked with the functions of
tools/verify-checkpoint-follow-vectors.py. For each case and for random orders of store
calls and faults, all released signatures must be of consistent trees and the stored size
must never decrease. Models with one rule left out must break this property.
"""

import hashlib
import importlib.util
import itertools
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
vector = json.loads((root / 'vectors/add-checkpoint-commit.json').read_bytes())
follow.vector = vector
follow.record_hash.cache_clear()
at, checkpoints = vector['at'], vector['checkpoints']
WITNESSES = ('witness', 'witness-old')
DAMAGED = {'other-origin', 'short-root', 'number-size', 'zero-time', 'zero-size-other-root', 'no-value'}
STORE, BUSY, CLOCK = (f'ADD_CHECKPOINT_{name}' for name in ('STORE', 'BUSY', 'CLOCK'))

for name, item in checkpoints.items():
    assert item['size'] == item['tree']['size'] and follow.range_hash(item['tree'], 0, int(item['size'])).hex() == item['rootHex'], name


def key_of(key, name, hinted):
    prefix, kind = follow.SPKI['ml-dsa-87']
    spki = bytes.fromhex(vector['keys'][key]['spkiHex'])
    assert spki.startswith(bytes.fromhex(prefix)) and len(spki) == len(prefix) // 2 + 2592
    raw = spki[len(prefix) // 2:]
    text = b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + spki if hinted else name.encode() + b'\n' + kind + raw
    return name, follow.sha(text)[:4], 'ml-dsa-87', raw


def signed(key, item, payload):
    return follow.signs(key, {'origin': item['origin'], 'size': int(item['size']), 'root': bytes.fromhex(item['rootHex'])}, payload)


# The witness lines, by checkpoint, time and key.
lines = {}
for name, line in vector['lines'].items():
    owner, identifier, payload = follow.split_line(line['text'])
    key = key_of(line['key'], vector['keys'][line['key']]['name'], True)
    assert (owner, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == int(line['timestamp']), name
    assert signed(key, checkpoints[line['checkpoint']], payload), name
    lines[line['checkpoint'], int(line['timestamp']), line['key']] = name


def consistent(first, second):
    """Whether one of two trees is a prefix of the other. The entries decide."""
    first, second = sorted((checkpoints[first], checkpoints[second]), key=lambda item: int(item['size']))
    assert first['origin'] == second['origin']
    changed = [item['tree'].get('changed', {}) for item in (first, second)]
    return all(changed[0].get(str(i)) == changed[1].get(str(i)) for i in range(int(first['size'])))


def read_request(request):
    """The status without a state, and what a state is compared with."""
    text, item = request['text'], checkpoints[request['checkpoint']]
    head, _, note = text.partition('\n\n')
    old, *proof = head.split('\n')
    if not old.startswith('old '):
        return {'status': 400}
    old, proof = int(old[4:]), [shared.strict_base64(line) for line in proof]
    body, _, tail = note.partition('\n\n')
    origin, size, node = body.split('\n')
    assert (origin, size, shared.strict_base64(node).hex()) == (item['origin'], item['size'], item['rootHex']) and str(old) == request['old']
    if not origin.startswith('log.example/'):
        return {'status': 404}
    owner, identifier, payload = follow.split_line(tail)
    key = key_of('log', origin, False)
    assert (owner, identifier) == key[:2]
    if not signed(key, item, payload):
        return {'status': 403}
    if old > int(size):
        return {'status': 400}
    return {'status': None, 'old': old, 'proof': proof, 'note': note}


requests = {name: read_request(item) for name, item in vector['requests'].items()}


def extends(name, state):
    """Whether the proof of a request shows that its tree extends the recorded one."""
    request, target = requests[name], checkpoints[vector['requests'][name]['checkpoint']]
    size, old, node = int(target['size']), state['size'], bytes.fromhex(target['rootHex'])
    if old == 0 or old == size:
        return request['proof'] == [] and (old == 0 or state['rootHex'] == target['rootHex'])
    return follow.holds(old, size, bytes.fromhex(state['rootHex']), node, request['proof'])


class Witness:
    """The store and all requests of one case. Each step is one store call that takes effect."""

    def __init__(self, item, rule=None):
        self.rule, self.now = rule, at
        self.states = {checkpoints[name]['origin']: self.state(name, time) for name, time in item['initial']}
        self.initial, self.history, self.released = dict(self.states), [], []
        self.calls = {}
        for name, call in item['requests'].items():
            first = requests[call['request']]
            answer = None
            if first['status']:
                answer = {'status': first['status'], 'body': ''}
            self.calls[name] = {**call, 'attempts': call.get('attempts', 4), 'answer': answer, 'next': 'read', 'signed': 0,
                                'origin': checkpoints[vector['requests'][call['request']]['checkpoint']]['origin']}

    @staticmethod
    def state(name, time):
        return {'checkpoint': name, 'size': int(checkpoints[name]['size']), 'rootHex': checkpoints[name]['rootHex'], 'timestamp': time}

    def step(self, name, kind, fault=None):
        call = self.calls[name]
        assert call['answer'] is None and call['next'] == kind, (name, kind, call)
        getattr(self, kind)(call, fault)

    def read(self, call, fault):
        if fault == 'throw' or fault in DAMAGED:
            call['answer'] = {'code': STORE}
            return
        previous = (self.initial if fault == 'old' else self.states).get(call['origin'])
        state = previous or {'size': 0, 'rootHex': follow.EMPTY.hex(), 'timestamp': 0}
        if requests[call['request']]['old'] != state['size']:
            call['answer'] = {'status': 409, 'contentType': 'text/x.tlog.size', 'body': f"{state['size']}\n"}
        elif not extends(call['request'], state):
            call['answer'] = {'status': 422, 'body': ''}
        elif self.now < state['timestamp']:
            call['answer'] = {'code': CLOCK}
        else:
            keys = WITNESSES if call.get('bothKeys') else WITNESSES[:1]
            target = vector['requests'][call['request']]['checkpoint']
            call.update(next='replace', previous=previous, record=self.state(target, self.now), signed=call['signed'] + len(keys), keys=keys)
            if self.rule == 'answer first':
                self.release(call)

    def release(self, call):
        record = call['record']
        self.released.append((call['origin'], record['checkpoint']))
        call['done'] = {'status': 200, 'lines': [lines.get((record['checkpoint'], record['timestamp'], key)) for key in call['keys']]}

    def replace(self, call, fault):
        current = self.states.get(call['origin'])
        same = current == call['previous'] or self.rule in ('no compare', 'answer first')
        if self.rule == 'compare the size only' and current and call['previous']:
            same = current['size'] == call['previous']['size']
        if fault in ('throw', 'no-value'):
            if self.rule == 'error is success':
                self.release(call)
            call['answer'] = call.get('done') or {'code': STORE}
        elif same:
            self.states[call['origin']] = call['record']
            self.history.append((call['origin'], call['record'], call))
            if fault is None:
                self.release(call)
            call['answer'] = call.get('done') or {'code': STORE}
        else:
            call['attempts'] -= 1
            call['next'] = 'read'
            if call['attempts'] == 0:
                call['answer'] = {'code': BUSY}

    def broken(self):
        """The rules of the property that this run breaks."""
        found = set()
        for (first_origin, first), (second_origin, second) in itertools.combinations(self.released, 2):
            if first_origin == second_origin and not consistent(first, second):
                found.add('fork')
        for origin in {origin for origin, _, _ in self.history}:
            records = [self.initial.get(origin), *(record for other, record, _ in self.history if other == origin)]
            for before, after in itertools.pairwise(record for record in records if record):
                if after['size'] < before['size']:
                    found.add('size')
                if after['timestamp'] < before['timestamp']:
                    found.add('time')
        # Each released tree is a prefix of the recorded one.
        for origin, name in self.released:
            state = self.states.get(origin)
            if state is None or state['size'] < int(checkpoints[name]['size']) or not consistent(name, state['checkpoint']):
                found.add('unrecorded')
        return found


def note_hash(record, call):
    note = requests[call['request']]['note']
    new = ''.join(vector['lines'][lines[record['checkpoint'], record['timestamp'], key]]['text'] for key in call['keys'])
    return hashlib.sha256((note + new).encode()).hexdigest()


def text(answer):
    return answer.get('code') or str(answer['status']) + ('_' + answer['body'].strip() if answer['status'] == 409 else '')


# The requests of the random orders.
POOL = ['5-n5', '5-n7', '5-n13', '5-n13-other', '5-n20', '7-n13', '13-n13']

if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 50
    for case in vector['cases']:
        run = Witness(case)
        for step in case['steps']:
            name, *rest = step.split(' ')
            if name == 'time':
                run.now = int(rest[0])
            else:
                run.step(name, *rest)
        answers = {name: call['answer'] for name, call in run.calls.items()}
        assert answers == case['answers'], (case['id'], answers)
        assert case['expected'] == '_AND_'.join(map(text, answers.values())), case['id']
        assert {name: call['signed'] for name, call in run.calls.items()} == case['signerCalls'], case['id']
        assert [{'origin': origin, 'size': str(record['size']), 'rootHex': record['rootHex'], 'timestamp': str(record['timestamp']), 'monitorNoteSha256': note_hash(record, call)}
                for origin, record, call in run.history] == case['history'], case['id']
        assert not run.broken(), (case['id'], run.broken())

    # Random orders of the store calls of up to four requests of one log, with faults.

    def random_run(source, rule):
        item = {'initial': [['n5', at - 60]], 'requests': {name: {'request': source.choice(POOL), 'attempts': source.randint(1, 4)} for name in 'abcd'[:source.randint(2, 4)]}}
        run = Witness(item, rule)
        while waiting := [name for name, call in run.calls.items() if call['answer'] is None]:
            if source.random() < 0.3:
                run.now += 1
            name = source.choice(waiting)
            kind = run.calls[name]['next']
            faults = ['throw', 'old'] if kind == 'read' else ['throw', 'write-then-throw']
            run.step(name, kind, source.choice(faults) if source.random() < 0.2 else None)
        return run

    RUNS, broken = 5000, {}
    for rule in (None, 'no compare', 'answer first', 'compare the size only', 'error is success'):
        source, broken[rule] = random.Random(20261223), {}
        released = 0
        for _ in range(RUNS):
            run = random_run(source, rule)
            released += len(run.released)
            for kind in run.broken():
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
        assert released > 4000, rule
    assert broken[None] == {}, broken[None]
    assert {'fork', 'size', 'unrecorded'} <= broken['no compare'].keys() and {'fork', 'size', 'unrecorded'} <= broken['answer first'].keys()
    # Equal sizes hide only the time of a refresh, because an equal size has an equal root here.
    assert broken['compare the size only'].keys() == {'time'} and 'unrecorded' in broken['error is success']
    print(f"add-checkpoint commit vectors verified: {len(vector['cases'])} cases, {len(vector['lines'])} witness lines; {RUNS} random orders keep the property;",
          '; '.join(f'{rule}: {sum(kinds.values())} faults' for rule, kinds in broken.items() if rule))
