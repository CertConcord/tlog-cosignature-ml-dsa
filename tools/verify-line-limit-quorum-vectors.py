#!/usr/bin/env python3
"""Independently check vectors/line-limit-quorum.json.

The results are derived with the models of tools/verify-witness-collect-vectors.py and
tools/verify-tlog-publish-vectors.py. This file then compares the choice of the lines with a
search over all sets of witnesses, and publishes notes with 62 log lines in random orders:
a checkpoint that satisfies the policy must be followed only by ones that satisfy it, and a
given note that satisfies the policy must leave one that does. Models with one rule changed
must break this.
"""

import functools
import hashlib
import importlib.util
import itertools
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), root / f'tools/verify-{name}-vectors.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collect, publish = load('witness-collect'), load('tlog-publish')
raw = (root / 'vectors/line-limit-quorum.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector = json.loads(raw)
sources = {}
for path, expected in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == expected, path
    sources[Path(path).stem] = json.loads(data)
ed25519 = publish.shared.ed25519
ed25519.verify = functools.lru_cache(None)(ed25519.verify)

trees = {**collect.checkpoints, **{name: (item['origin'], item['size'], bytes.fromhex(item['rootHex'])) for name, item in vector['checkpoints'].items()}}
bodies = {name: f"{item['origin']}\n{item['size']}\n{collect.b64(trees[name][2])}\n" + ('x' * item['extension'] + '\n' if 'extension' in item else '')
          for name, item in vector['checkpoints'].items()}
vkeys = {name: collect.verifier_text(key) for name, key in vector['keys'].items()}
texts = {name: line['text'] for name, line in vector['lines'].items()}
for name, line in vector['lines'].items():
    key = collect.shared.verifier_key(vkeys[line['key']].encode(), vector['keys'][line['key']]['role'])
    key_name, identifier, payload = collect.split(line['text'])
    assert (key_name, identifier) == key[:2], name
    if key[2] == 'ed25519':
        assert ed25519.verify(key[3], bodies[line['checkpoint']].encode(), payload), name
    else:
        assert int.from_bytes(payload[:8], 'big') == line['timestamp'] and collect.shared.ml_dsa_verifies(key, *trees[line['checkpoint']], payload), name
assert vector['keys']['log-61']['spkiHex'] == sources['monitor-65-signatures']['logSpkiHex'][61]
collect.start, collect.skew = vector['at'], vector['maxFutureSkew']
assert publish.skew == vector['maxFutureSkew']
collect.vkeys.update(vkeys), collect.texts.update(texts)
publish.vkeys.update(vkeys), publish.texts.update(texts), publish.ids.update({text: name for name, text in texts.items()})


def note(value):
    if value is None:
        return None
    name = value['checkpoint']
    return {'text': bodies[name] + '\n' + ''.join(texts[line] for line in [*(f"{name}-log-{i}" for i in range(value['logs'])), *value['lines']])}


def policy_lines(count, rest):
    return (*(f'log <log-{i}>' for i in range(count)), *rest)


def derive_publish(case, rules=()):
    lines = policy_lines(max(call['logs'] for call in case['calls'].values()), case['policy'])
    run = publish.replay({'at': vector['at'], **case, 'policy': lines, 'stored': note(case['stored']),
                          'calls': {name: {'note': note(call)} for name, call in case['calls'].items()}}, rules)
    result = publish.outcome_of(run)
    names = result['final']['lines']
    logs = [name for name in names if '-log-' in name]
    assert names[:len(logs)] == logs
    result['final'] = {'sha256': result['final']['sha256'], 'logs': len(logs), 'lines': names[len(logs):]}
    return result, run.broken


# The largest reading of the clock decides. No line in these cases has a time between two readings of one that counts.
def model(case, rule=None, *, count_ml_dsa_44=None):
    return collect.derive({**case, **({'later': max(case['clock'])} if 'clock' in case else {})},
                          change=rule, count_ml_dsa_44=count_ml_dsa_44)


def changed_by(function, rule):
    """The names of the cases of one function that a changed rule changes."""
    found = set()
    for case in vector['cases']:
        if case['function'] != function:
            continue
        if rule == 'only the fewest bytes':
            same = model(case, rule, count_ml_dsa_44=True) == model(case, count_ml_dsa_44=True)
        elif function == 'collectWitnessLines':
            same = model(case, rule) == collect.stored_result(case)
        else:
            same = all(value == case[field] for field, value in derive_publish(case, (rule,))[0].items())
        if not same:
            found.add(case['id'].removeprefix('line-limit-quorum-'))
    return found


def random_choice(source, rule):
    """One choice of lines. Returns whether it is right, and whether both limits are in the way of the two sets."""
    names, groups = [f'w{i}' for i in range(source.randint(2, 7))], {}
    free = names[:]
    while len(free) > 1 and source.random() < 0.8:
        members = [free.pop(source.randrange(len(free))) for _ in range(source.randint(1, min(4, len(free))))]
        groups[f'g{len(groups)}'] = (source.randint(1, len(members)), members)
        free.append(f'g{len(groups) - 1}')
    quorum, sizes = source.choice(free), {name: source.randint(1, 30) for name in names}
    counting = {name for name in names if source.random() < 0.2}
    order = [name for name in names if name not in counting and source.random() < 0.9]
    limits = source.choice([(source.randint(0, 5), 1000), (1000, source.randint(0, 80)), (source.randint(0, 5), source.randint(0, 80))])
    policy = collect.shared.Policy([], dict.fromkeys(names, (None, None, 'ml-dsa-87')), groups, quorum, False)
    chosen = collect.choose(order, sizes, counting, policy, *limits, rule)
    enough = lambda items: collect.shared.witnessed(quorum, groups, {*items, *counting})
    fits = lambda items: len(items) <= limits[0] and sum(sizes[name] for name in items) <= limits[1]
    assert fits(chosen)
    size = lambda items: sum(sizes[name] for name in items)
    sets = [items for count in range(len(order) + 1) for items in itertools.combinations(order, count) if enough(items)]
    possible = any(map(fits, sets))
    # Another set can fit only if the one with the fewest lines has too many bytes, and the one with the fewest bytes too many lines.
    blocked = possible and size(min(sets, key=lambda items: (len(items), size(items)))) > limits[1] and len(min(sets, key=lambda items: (size(items), len(items)))) > limits[0]
    return enough(chosen) == possible, blocked


POLICIES = [('group q all w1 w2', 'quorum q'), ('group q any w0 w3', 'quorum q'), ('group a all w1 w2', 'group b all w0 w3', 'group q any a b', 'quorum q'),
            ('group q 2 w0 w1 w2 w3', 'quorum q')]


def random_publications(seed, rule=None):
    source, found = random.Random(seed), set()
    lines = policy_lines(62, [*(f'witness w{i} <w{i}>' for i in range(4)), *source.choice(POLICIES)])
    run = publish.Run(None, vector['at'], lines, (rule,) if rule else ())
    for count in range(6):
        keys = source.sample(range(4), source.randint(0, 2))
        given = note({'checkpoint': 'many', 'logs': 62, 'lines': [source.choice([name for name in texts if name.startswith(f'w{key}-many')]) for key in keys]})['text']
        run.start(str(count), given)
        met = publish.check(given, lines, run.at)[5]
        while str(count) in run.pending:
            run.act(str(count))
            run.at += source.choice([0, 0, 0, 10])
        if met and not publish.check(run.stored, lines, run.at)[5]:
            found.add('no quorum')
        run.at += source.choice([0, 0, 10, 20])
    return found | run.broken


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 47
    for case in vector['cases']:
        if case['function'] == 'collectWitnessLines':
            assert model(case) == collect.stored_result(case), (case['id'], model(case), collect.stored_result(case))
            assert case.get('clockReads') == (len(case['clock']) if 'clock' in case else None)
        else:
            result, broken = derive_publish(case)
            assert result == {name: case[name] for name in result} and not broken, (case['id'], result)
    # The control of the fewest bytes compares two counted runs, so the counted run has to be the recorded one.
    for case in vector['cases']:
        if case['function'] == 'collectWitnessLines':
            assert model(case, count_ml_dsa_44=True) == collect.stored_result(case), case['id']
    controls = {(function, rule): changed_by(function, rule) for function, rules in {
        'collectWitnessLines': ('policy order only', 'only the fewest lines', 'only the fewest bytes', 'a line in the checkpoint has a cost'),
        'publishCheckpoint': ('the joined note is always used', 'the new note is not used')}.items() for rule in rules}
    assert len(controls['collectWitnessLines', 'policy order only']) == 18
    assert controls['collectWitnessLines', 'only the fewest lines'] == {'the-fewest-bytes', 'the-fewest-bytes-fit-exactly'}
    assert controls['collectWitnessLines', 'only the fewest bytes'] == {'the-fewest-lines'}
    assert controls['collectWitnessLines', 'a line in the checkpoint has a cost'] == {'a-line-in-the-checkpoint-and-a-new-one-against-two'}
    stored = {'the-stored-note-has-the-quorum', 'the-stored-note-is-first-of-two-now', 'the-stored-note-is-earlier', 'the-stored-note-is-first-of-two-later', 'bytes-and-the-stored-note'}
    given = {'the-given-note-has-the-quorum', 'the-given-note-is-earlier', 'the-given-note-has-it-now-and-the-stored-later', 'bytes-and-the-given-note', 'the-given-note-after-a-lost-write'}
    lost = {'the-stored-note-after-a-lost-write'}
    assert controls['publishCheckpoint', 'the new note is not used'] == given
    assert controls['publishCheckpoint', 'the joined note is always used'] == given | stored | lost

    source = random.Random(20261228)
    for _ in range(20000):
        right, two_limits = random_choice(source, None)
        assert right or two_limits
    # One line with 9 bytes, two with 7 together, or three with 3 together. The two lines would fit.
    groups, sizes = {'a': (2, ['w1', 'w2']), 'b': (3, ['w3', 'w4', 'w5']), 'q': (1, ['w0', 'a', 'b'])}, dict(zip(['w0', 'w1', 'w2', 'w3', 'w4', 'w5'], [9, 3, 4, 1, 1, 1]))
    policy = collect.shared.Policy([], dict.fromkeys(sizes, (None, None, 'ml-dsa-87')), groups, 'q', False)
    chosen = collect.choose([*sizes][::-1], sizes, set(), policy, 2, 7)
    assert chosen == ['w5', 'w4'] and sizes['w1'] + sizes['w2'] == 7
    for rule in ('policy order only', 'a line in the checkpoint has a cost'):
        assert any(not right and not two_limits for right, two_limits in (random_choice(source, rule) for _ in range(5000))), rule
    # Three log lines, of which only the last one has the name of the log, and space for two. No signature is checked here.
    verify, names, raw = ed25519.verify, ['log.example/a', 'log.example/b', 'log.example/c'], [bytes([i]) * 32 for i in range(3)]
    ed25519.verify = lambda *_: True
    ids = [collect.sha(name.encode() + b'\n\x01' + key)[:4] for name, key in zip(names, raw)]
    lines = (*(f"log {name}+{hint.hex()}+{collect.b64(bytes([1]) + key)}" for name, hint, key in zip(names, ids, raw)), 'quorum none')
    signed = [f"\u2014 {name} {collect.b64(hint + bytes(64))}\n" for name, hint in zip(names, ids)]
    head = f"{names[2]}\n7\n{collect.b64(trees['many'][2])}\n"
    body = head + 'x' * (1048576 - len(head) - 2 - 2 * len(signed[0].encode())) + '\n\n'
    run = publish.Run(body + signed[0] + signed[2], vector['at'], lines)
    run.start('a', body + signed[1] + signed[2])
    while 'a' in run.pending:
        run.act('a')
    assert run.answers['a'] == {'checkpoint': body + signed[0] + signed[2], 'published': False, 'quorumMet': True} and not run.writes
    ed25519.verify = verify
    publish.check.cache_clear()
    RUNS = 300
    assert not any(random_publications(seed) for seed in range(RUNS))
    broken = {rule: [random_publications(seed, rule) for seed in range(RUNS)] for rule in ('the joined note is always used', 'the new note is not used')}
    assert any('quorum' in found for found in broken['the joined note is always used'])
    assert any('no quorum' in found for found in broken['the new note is not used'])
    print(f"line-limit-quorum vectors verified: {len(vector['cases'])} cases; 20000 random choices agree with a search over all sets; "
          f"{RUNS} random series of publications keep the rule;", '; '.join(f'{rule}: {len(found)} changed' for (_, rule), found in controls.items()))
