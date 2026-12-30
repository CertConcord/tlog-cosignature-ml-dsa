#!/usr/bin/env python3
"""Independently check vectors/tlog-publish.json.

A model of the publication, written from section 9 of the draft, runs the steps of each
case and gives the answers, the writes and the note that clients read at the end. Policies
and signatures are checked with tools/tlog_policy_verify.py. For each case and for random
orders with faults, a published checkpoint that satisfies the policy must be followed only
by ones that satisfy it and have no smaller size, and a call that reports a publication must
have stored its note. Models with changed rules must break this.
"""

import base64
import functools
import hashlib
import importlib.util
import json
import random
import re
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
# One signature is checked in many orders.
shared.ml_dsa_verifies = functools.lru_cache(None)(shared.ml_dsa_verifies)
sha = lambda data: hashlib.sha256(data).digest()
digest = lambda text: sha(text.encode()).hex()
b64 = lambda data: base64.b64encode(data).decode()
vector = json.loads((root / 'vectors/tlog-publish.json').read_bytes())
(path, expected), = vector['sourceVectors'].items()
data = (root / path).read_bytes()
assert sha(data).hex() == expected
policies, skew = json.loads(data), vector['maxFutureSkew']


def merkle(hashes):
    if len(hashes) == 1:
        return hashes[0]
    k = 1 << (len(hashes) - 1).bit_length() - 1
    return sha(b'\1' + merkle(hashes[:k]) + merkle(hashes[k:]))


bodies = dict(policies['bodies'])
for name, item in vector['checkpoints'].items():
    node = merkle([sha(f"\0{vector['recordPrefixAscii']}{item['records']}-{i}".encode()) for i in range(item['size'])])
    assert node.hex() == item['rootHex'], name
    bodies[name] = f"{item['origin']}\n{item['size']}\n{b64(node)}\n"

SPKI87 = shared.SPKI87.hex()


def verifier_text(key):
    assert key['algorithm'] == 'ml-dsa-87' and key['spkiHex'].startswith(SPKI87)
    raw, name = bytes.fromhex(key['spkiHex'][len(SPKI87):]), key['name'].encode()
    material = shared.PRIVATE + raw
    hinted = b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + bytes.fromhex(key['spkiHex'])
    identifier = sha(hinted if key['role'] == 'witness' else name + b'\n' + material)[:4]
    return f"{key['name']}+{identifier.hex()}+{b64(material)}"


vkeys = {**policies['vkeys'], **{name: verifier_text(key) for name, key in vector['keys'].items()}}
texts = {**policies['lines'], **{name: line['text'] for name, line in vector['lines'].items()}}


def split(line):
    dash, name, encoded = line[:-1].split(' ')
    payload = shared.strict_base64(encoded)
    assert dash == '\u2014' and line.endswith('\n')
    return (name, payload[:4]), payload[4:]


stamp_of = lambda line: int.from_bytes(split(line)[1][:8], 'big')
for name, line in vector['lines'].items():
    key = shared.verifier_key(vkeys[line['key']].encode(), vector['keys'][line['key']]['role'])
    checkpoint = vector['checkpoints'][line['checkpoint']]
    identity, payload = split(line['text'])
    assert identity == key[:2] and stamp_of(line['text']) == line['timestamp'], name
    valid = shared.ml_dsa_verifies(key, checkpoint['origin'], checkpoint['size'], bytes.fromhex(checkpoint['rootHex']), payload)
    assert valid is not line.get('damaged', False), name


def note_of(value):
    if value is None or 'text' in value:
        return value and value['text']
    fill, lines = value.get('fill', {'count': 0}), [texts[name] for name in value['lines']]
    for i in range(fill['count']):
        size = fill.get('bytes', 1) if i == fill['count'] - 1 else 1
        lines.append(f"\u2014 filler.example/{i} {b64(bytes([i + 1]) * 4 + bytes([fill.get('mark', 0)]) * size)}\n")
    return bodies[value['checkpoint']] + '\n' + ''.join(lines)


@functools.lru_cache(None)
def policy_of(lines, count_ml_dsa_44=False):
    return shared.parse_policy(''.join(re.sub(r'<([a-z0-9-]+)>', lambda m: vkeys[m[1]], line) + '\n' for line in lines).encode(), count_ml_dsa_44=count_ml_dsa_44)


class Refused(Exception):
    pass


@functools.lru_cache(100000)
def check(text, lines, at, count_ml_dsa_44=False):
    """The body, origin, size, root, signature lines and quorum of a note, or the code of its fault."""
    if '\n\n' not in text or not text.endswith('\n') or len(text.encode()) > 1048576:
        return 'CHECKPOINT_ENCODING'
    try:
        code = shared.check_note(text, policy_of(lines, count_ml_dsa_44), {'at': at, 'maxFutureSkew': skew})[0]
    except shared.Refused as error:
        code = str(error)
    if code not in ('VALID', 'TLOG_POLICY_QUORUM_NOT_MET'):
        return code
    body, _, tail = text.partition('\n\n')
    origin, size, node = body.split('\n')[:3]
    return body + '\n', origin, int(size), node, tuple(line + '\n' for line in tail[:-1].split('\n')), code == 'VALID'


def later(old, new, at, rules):
    """Rule 1. At one time the stored line stays."""
    if old is None or new is None:
        return old or new
    if stamp_of(old) == stamp_of(new):
        return old
    first, second = sorted((old, new), key=stamp_of)
    return first if stamp_of(second) > at + skew and 'future line wins' not in rules else second


def first_time(text, lines, at, count_ml_dsa_44):
    """The first time of the clock, from `at`, at which a note satisfies the policy."""
    policy = policy_of(lines, count_ml_dsa_44)
    eligible = {key[:2] for key in policy[1].values() if shared.can_count(policy, key)}
    reached = {stamp_of(line) - skew for line in check(text, lines, at, count_ml_dsa_44)[4] if split(line)[0] in eligible}
    times = [at, *sorted(time for time in reached if at < time < 1 << 53)]
    return next((time for time in times if check(text, lines, time, count_ml_dsa_44)[5]), float('inf'))


def join(stored, new, lines, at, rules, count_ml_dsa_44):
    policy = policy_of(lines, count_ml_dsa_44)
    logs, witnesses, _, _ = policy
    old, own = ({split(line)[0]: line for line in note[4]} for note in (stored, new))
    same = stored[0] == new[0]
    result, extra = [], set()
    for key in logs:
        a, b = old.pop(key[:2], None), own.pop(key[:2], None)
        a = a if same else None
        result.append((b or a) if key[2] == 'ed25519' else later(a, b, at, rules))
    for key in witnesses.values():
        line = later(old.pop(key[:2], None), own.pop(key[:2], None), at, rules)
        result.append(line)
        if line and not shared.can_count(policy, key):
            extra.add(line)
    priority = [line for line in result if line and line not in extra] + [line for line in result if line in extra]
    result += own.values()
    priority += own.values()
    if same:
        remaining = [line for identity, line in old.items() if identity not in own]
        result += remaining
        priority += remaining
    header, kept = new[0] + '\n', set()
    octets = len(header.encode())
    for line in priority:
        width = len(line.encode())
        if len(kept) < 64 and octets + width <= 1048576:
            kept.add(line)
            octets += width
    return header + ''.join(line for line in result if line in kept)


def publish(text, lines, clock, attempts=4, rules=(), *, count_ml_dsa_44=False):
    """The steps of the draft. Yields each operation of the store and gets its answer."""
    def usable(note, at):
        result = check(note, lines, at, count_ml_dsa_44)
        if isinstance(result, str):
            raise Refused(result)
        return result

    def now():
        if clock() < 0:
            raise Refused('TLOG_PUBLISH_CLOCK')
        return clock()

    usable(text, now())
    for _ in range(attempts):
        previous = yield 'read', None, None
        if previous == 'FAULT':
            raise Refused('TLOG_PUBLISH_READ')
        at = now()
        new, written = usable(text, at), text
        if previous is not None:
            stored = check(previous, lines, at, count_ml_dsa_44)
            if isinstance(stored, str):
                raise Refused('TLOG_PUBLISH_STORED')
            if stored[1] != new[1]:
                raise Refused('TLOG_PUBLISH_ORIGIN')
            keep = new[2] < stored[2] and 'smaller size is written' not in rules
            if new[2] == stored[2]:
                if new[3] != stored[3]:
                    raise Refused('TLOG_PUBLISH_ROOT')
                if 'lines are not joined' not in rules:
                    joined = written = join(stored, new, lines, at, rules, count_ml_dsa_44)
                    # Lines can be left out. The first note with the smallest time is used.
                    notes = [written] if 'the joined note is always used' in rules else [written, previous, text]
                    if 'the new note is not used' in rules:
                        notes.pop()
                    # A joined note can also lose the only log line that counts.
                    if check(written, lines, at, count_ml_dsa_44) == 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED' and len(notes) > 1:
                        notes = notes[1:]
                    else:
                        usable(written, at)
                    written = min(notes, key=lambda note: first_time(note, lines, at, count_ml_dsa_44))
                    keep = written == previous != joined
                    new = usable(written, at)
            elif not keep and not new[5] and 'larger size needs no quorum' not in rules:
                # The lines of the stored note count if the clock can reach their time.
                keep = stored[5] if 'only the present time counts' in rules else first_time(previous, lines, at, count_ml_dsa_44) < float('inf')
            if keep:
                return {'checkpoint': previous, 'published': False, 'quorumMet': stored[5]}
            if written == previous:
                return {'checkpoint': previous, 'published': True, 'quorumMet': stored[5]}
        answer = yield 'replace', previous, written
        if answer == 'FAULT':
            raise Refused('TLOG_PUBLISH_STORE')
        if answer or 'false is success' in rules:
            return {'checkpoint': written, 'published': True, 'quorumMet': new[5]}
    raise Refused('TLOG_PUBLISH_BUSY')


class Run:
    """One store and the calls that use it. `history` has every text that was stored."""

    def __init__(self, stored, at, lines, rules=(), *, count_ml_dsa_44=False):
        self.stored, self.at, self.lines, self.rules = stored, at, lines, rules
        self.count_ml_dsa_44 = count_ml_dsa_44
        self.answers, self.writes, self.pending, self.calls, self.history, self.broken = {}, [], {}, {}, [stored], set()

    def start(self, name, text, attempts=4):
        self.answers[name] = None
        self.calls[name] = publish(text, self.lines, lambda: self.at, attempts, self.rules, count_ml_dsa_44=self.count_ml_dsa_44)
        self.advance(name, None)

    def advance(self, name, value):
        try:
            self.pending[name] = self.calls[name].send(value)
        except StopIteration as stop:
            self.pending.pop(name, None)
            self.answers[name] = stop.value
            if stop.value['published'] and stop.value['checkpoint'] not in self.history:
                self.broken.add('answer')
        except Refused as error:
            self.pending.pop(name, None)
            self.answers[name] = {'code': str(error)}

    def write(self, name, text):
        before = self.stored if self.stored is None else check(self.stored, self.lines, self.at, self.count_ml_dsa_44)
        after = check(text, self.lines, self.at, self.count_ml_dsa_44)
        if isinstance(after, str):
            self.broken.add('form')
        elif before is not None:
            if after[2] < before[2]:
                self.broken.add('size')
            if before[5] and not after[5]:
                self.broken.add('quorum')
        self.stored = text
        self.history.append(text)
        self.writes.append({'by': name, 'sha256': digest(text)})

    def act(self, name, fault=None):
        kind, previous, text = self.pending[name]
        if kind == 'read':
            return self.advance(name, 'FAULT' if fault else self.stored)
        equal = self.stored == previous or 'store does not compare' in self.rules
        if equal and fault in (None, 'write-then-throw', 'write-then-one'):
            self.write(name, text)
        self.advance(name, 'FAULT' if fault else equal)


ids = {text: name for name, text in texts.items()}


def names_of(text):
    if '\n\n' not in text:
        return []
    lines = text.partition('\n\n')[2].splitlines(keepends=True)
    return [ids.get(line) or f"fill-{split(line)[0][0].split('/')[1]}-{split(line)[1][0]}" for line in lines]


def expected_of(answer):
    if answer is None:
        return 'STOPPED'
    return answer.get('code') or ('PUBLISHED' if answer['published'] else 'KEPT') + ('_MET' if answer['quorumMet'] else '_UNMET')


def replay(item, rules=()):
    legacy = count_for(item)
    run = Run(note_of(item['stored']), item.get('at', vector['at']), tuple(item['policy']), rules, count_ml_dsa_44=legacy)
    for name, call in item['calls'].items():
        run.start(name, note_of(call['note']), call.get('attempts', 4))
    for step in item['steps']:
        name, kind, *fault = step.split(' ')
        if name == 'time':
            run.at = int(kind)
        elif kind == 'finish':
            while name in run.pending:
                run.act(name)
        else:
            assert run.pending[name][0] == kind, (item['id'], step)
            run.act(name, *fault)
    return run


def outcome_of(run):
    answers = {name: answer and {**answer, **({'checkpoint': digest(answer['checkpoint'])} if 'checkpoint' in answer else {})} for name, answer in run.answers.items()}
    final = None if run.stored is None else {'sha256': digest(run.stored), 'lines': names_of(run.stored)}
    return {'expected': '_AND_'.join(map(expected_of, run.answers.values())), 'answers': answers, 'writes': run.writes, 'final': final}


POLICY = ('log <log>', 'witness w1 <w1>', 'witness w2 <w2>', 'group q all w1 w2', 'quorum q')
sizes = {'two': 2, 'three': 3, 'four': 4}
pool = {size: [name for name, line in vector['lines'].items() if line['checkpoint'] == size and line['key'] in ('w1', 'w2') and not line.get('damaged')] for size in sizes}


def random_order(seed, rules=()):
    pick = random.Random(seed)
    run, count, waiting = Run(None, vector['at'], POLICY, rules), 0, 6
    while waiting or run.pending:
        if waiting and (not run.pending or pick.random() < 0.3):
            size, keys = pick.choice(['two', 'three', 'three', 'three', 'four']), pick.sample(['w1', 'w2'], pick.randrange(3))
            lines = [pick.choice([name for name in pool[size] if vector['lines'][name]['key'] == key]) for key in keys]
            log = 'log-three-later' if size == 'three' and run.at > vector['at'] and pick.random() < 0.5 else f'log-{size}'
            run.start(f'c{count}', note_of({'checkpoint': size, 'lines': [log, *lines]}))
            count, waiting = count + 1, waiting - 1
        elif pick.random() < 0.1:
            run.at += 30
        else:
            name = pick.choice(sorted(run.pending))
            kind = run.pending[name][0]
            faults = ['throw'] if kind == 'read' else ['throw', 'write-then-throw', 'no-value']
            run.act(name, pick.choice(faults) if pick.random() < 0.08 else None)
    met = run.stored is not None and not isinstance(check(run.stored, POLICY, run.at), str) and check(run.stored, POLICY, run.at)[5]
    return run.broken, met


if __name__ == '__main__':
    for item in vector['cases']:
        result = replay(item)
        assert outcome_of(result) == {name: item[name] for name in ('expected', 'answers', 'writes', 'final')} and not result.broken, (item['id'], outcome_of(result))
    assert len({item['id'] for item in vector['cases']}) == 72

    case = next(item for item in vector['cases'] if item['id'] == 'tlog-publish-mldsa44-witness-line-is-kept')
    run = replay(case)
    assert not run.broken and 'd44' in names_of(run.stored)
    run.write('drop d44', run.stored.replace(texts['d44'], '', 1))
    assert run.broken == {'quorum'}

    # The comparison of the three notes hides this rule from the property, but not from the cases.
    assert sum(outcome_of(replay(item, ('future line wins',)))['final'] != item['final'] for item in vector['cases']) == 2
    results = [random_order(seed) for seed in range(5000)]
    assert not any(broken for broken, _ in results)
    assert 1000 < sum(met for _, met in results) < 5000
    CONTROLS = {'lines are not joined': 'quorum', 'larger size needs no quorum': 'quorum', 'smaller size is written': 'size',
                'future line wins and the joined note is always used': 'quorum', 'only the present time counts': 'quorum', 'store does not compare': 'quorum', 'false is success': 'answer'}
    found = {}
    for rule, fault in CONTROLS.items():
        found[rule] = sum(fault in random_order(seed, rule.split(' and '))[0] for seed in range(1000))
        assert found[rule], rule
    print(f"tlog-publish vectors verified: {len(vector['cases'])} cases; 5000 random orders keep the rule, {sum(met for _, met in results)} end with a quorum; "
          + '; '.join(f'{rule}: {count}' for rule, count in found.items()))
