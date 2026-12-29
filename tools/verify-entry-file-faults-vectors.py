#!/usr/bin/env python3
"""Verify the repeated appends, public entry reads and request sizes without Node."""

import base64
import importlib.util
import json
from collections import Counter
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_repeat', root / 'tools/verify-tlog-commit-repeat-vectors.py')
repeat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repeat)
commit, follow, shared, sha = repeat.commit, repeat.follow, repeat.shared, repeat.sha
vector = json.loads((root / 'vectors/entry-file-faults.json').read_bytes())
origin = vector['origin']
assert vector['recordPrefixAscii'] == commit.prefix
assert vector['answersHavePrevious'] is True
assert vector['key']['algorithm'] == 'ml-dsa-87'
prefix, kind = follow.SPKI['ml-dsa-87']
spki = bytes.fromhex(vector['key']['spkiHex'])
assert spki.startswith(bytes.fromhex(prefix)) and len(spki) == len(prefix) // 2 + 2592
raw = spki[len(prefix) // 2:]
key = origin, sha(origin.encode() + b'\n' + kind + raw)[:4], 'ml-dsa-87', raw

checkpoints = {}
for name, item in vector['checkpoints'].items():
    body, separator, line = item['text'].partition('\n\n')
    owner, size, node = body.split('\n')
    signer, identifier, payload = follow.split_line(line)
    assert separator and (owner, size, shared.strict_base64(node).hex(), signer, identifier) == (
        origin, item['size'], item['rootHex'], *key[:2]), name
    assert payload[:8] == int(item['timestamp']).to_bytes(8, 'big'), name
    assert follow.signs(key, {'origin': origin, 'size': int(size), 'root': bytes.fromhex(item['rootHex'])}, payload), name
    coordinate = int(size), item['rootHex'], int(item['timestamp'])
    assert coordinate not in checkpoints, name
    checkpoints[coordinate] = name
commit.checkpoints.clear()
commit.checkpoints.update(checkpoints)

cases = {case['id']: case for case in vector['cases']}
assert len(cases) == len(vector['cases']) == 25
assert all(name.startswith('entry-file-faults-') for name in cases)
assert Counter(case['call'] for case in cases.values()) == {'commitAppend': 16, 'entriesFromTiles': 2, 'encodeSubtreeRequest': 7}


def public_read(case):
    source = cases[case['from']]
    entries = repeat.numbered('old', source['initial']) + repeat.entries_of(source, 'a') + repeat.entries_of(source, 'c')
    size, start, end = (case[field] for field in ('size', 'start', 'end'))
    assert 0 <= start < end <= size <= len(entries)
    bundle = start // 256
    assert (end - 1) // 256 == bundle
    first = 256 * bundle
    width = min(256, size - first)
    path = commit.path_of('entries', bundle, 256)
    _, changed, offset = next(step for step in source['steps'] if step.startswith('change ')).split()
    assert changed == path
    data = bytearray(commit.tree(entries)[1][path])
    data[int(offset)] ^= 1
    parts = commit.bundle_entries(bytes(data), 256)
    assert parts is not None
    _, files = commit.tree(entries[:size])
    hashes = files[commit.path_of(0, bundle, width)]
    for index, entry in enumerate(parts[:width]):
        if commit.leaf(entry) != hashes[index * 32:(index + 1) * 32]:
            return {'expected': 'TLOG_TILES_ENTRY_HASH', 'path': commit.path_of('entries', bundle, width),
                    'index': str(first + index)}
    return {'expected': 'VALID'}


def encode(case, rule):
    node = base64.b64encode(bytes.fromhex('4813494d137e1631bba301d5acab6e7bb7aa74ce1185d456565ef51d737677b2')).decode()
    line = base64.b64encode(bytes.fromhex('01020304') + bytes([9]) * 8).decode()
    extension = case['fill'] * case['count'] + case.get('tail', '')
    checkpoint = f'log.example/l\n1\n{node}\n{extension}\n\n\u2014 witness.example/w {line}\n'
    wire = f'subtree 0 1\n{node}\n' + f'{node}\n' * case.get('proof', 0) + f'\n{checkpoint}'
    length = len(wire.encode('utf-8'))
    assert length == case['wireBytes'] and len(checkpoint.encode('utf-8')) <= 1048576
    parsed = length <= 1048576
    if case.get('tail'):
        assert len(wire) <= 1048576 < length
    if not parsed and rule != 'no encoder byte limit':
        return {'expected': 'SUBTREE_REQUEST'}
    return {'expected': 'VALID', 'bytes': length, 'parsed': parsed}


def outcome(case, rule=None):
    if case['call'] == 'commitAppend':
        run, answers = repeat.replay(case, vector['at'], rule)
        return {'expected': '_AND_'.join(map(commit.text, answers.values())), 'answers': answers, 'events': run.events}
    if case['call'] == 'entriesFromTiles':
        return public_read(case)
    assert case['call'] == 'encodeSubtreeRequest'
    return encode(case, rule)


fields = ('expected', 'answers', 'events', 'path', 'index', 'bytes', 'parsed')
normal = {name: outcome(case) for name, case in cases.items()}
for name, result in normal.items():
    expected = {field: cases[name][field] for field in fields if field in cases[name]}
    assert result == expected, (name, result, expected)
used = {event.split()[2] for case in normal.values() for event in case.get('events', []) if event.split()[1] == 'sign'}
assert used == set(vector['checkpoints']), used

rules = {
    'full bundles are checked whole': {'full-before', 'full-after', 'full-both-sides', 'full-adjacent',
                                     'two-bundles-full-fault', 'ends-at-512', 'different-entries'},
    'partial bundles are also sliced': {'two-bundles-partial-fault', 'ends-at-511'},
    'no encoder byte limit': {'subtree-1048577', 'subtree-two-byte-characters-1048577', 'subtree-proof-1048577'},
}
for rule, expected in rules.items():
    changed = {name for name, case in cases.items() if outcome(case, rule) != normal[name]}
    assert changed == {'entry-file-faults-' + name for name in expected}, (rule, changed)
    print(f'{rule}: {", ".join(sorted(changed))}')
print(f'entry-file-faults vectors verified: {len(cases)} cases, {len(checkpoints)} checkpoints')
