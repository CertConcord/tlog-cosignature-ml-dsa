#!/usr/bin/env python3
"""Independently check vectors/witness-restore.json.

A model of the check, written from section 4 of the draft, derives the result of each case,
the record to store, the tiles that are read and the evidence. Trees are rebuilt from their
entries. Signatures use the helpers of tools/verify-checkpoint-follow-vectors.py. The model
also runs random orders of requests, stops, copies of the record and restores. All released
cosignatures must be of one tree, and their sizes and times must not go back. Models with one
rule changed must break this.
"""

import functools
import importlib.util
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared, sha, join = follow.shared, follow.sha, follow.join
vector = json.loads((root / 'vectors/witness-restore.json').read_bytes())
sources = []
for path, expected in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert sha(data).hex() == expected, path
    sources.append(json.loads(data))
restore, rotation, policies = sources
prefix = restore['recordPrefixAscii']


# Trees are tuples of entries. A smaller tree is a prefix if its tuple is one.
@functools.lru_cache(None)
def range_hash(entries):
    if len(entries) < 2:
        return sha(b'\0' + entries[0]) if entries else follow.EMPTY
    k = follow.largest_split(len(entries))
    return join(range_hash(entries[:k]), range_hash(entries[k:]))


def tiles_of(entries):
    """The bytes of every hash tile of a tree, by path."""
    result = {}
    for level in range(8):
        step, count = 256 ** level, len(entries) >> 8 * level
        hashes = [range_hash(entries[i * step:(i + 1) * step]) for i in range(count)]
        for index in range((count + 255) // 256):
            part = hashes[256 * index:256 * index + 256]
            result[follow.tile_path(level, index, len(part))] = b''.join(part)
    return result


class Refused(Exception):
    def __init__(self, code, **extra):
        super().__init__(code)
        self.answer = {'code': code, **extra}


def compare_tiles(largest, tree, read):
    """The tiles for one smaller size: form, presence, then each against the largest tree."""
    right = tiles_of(largest)
    found = {path: read(path) for path in follow.tiles_for(len(largest), len(tree))}
    for path, octets in found.items():
        if octets is not None and len(octets) != len(right[path]):
            raise Refused('TLOG_TILES_LENGTH', path=path)
    for path, octets in found.items():
        if octets is None:
            raise Refused('TLOG_TILES_MISSING', path=path)
    # A partial tile is checked against the root only, so the fault names no path.
    for full in (False, True):
        for path, octets in found.items():
            if ('.p/' not in path) is full and octets != right[path]:
                raise Refused('TLOG_TILES_ROOT', **({'path': path} if full else {}))


def check_witness(record, notes, compare, rules=()):
    """The steps of the draft. The record is (tree, time) or None, and so is each note without
    None. A tree of size zero with another root is given as None. Returns the result, the
    place of the largest tree, the conflicts as (place, place of the other tree, computed size
    or None) and the next record as (tree, time)."""
    size = lambda item: 0 if item[1] is None else len(item[1])
    signed = [(i, tree, time) for i, (tree, time) in enumerate(notes)]
    everything = signed + ([] if record is None else [(None, *record)])
    # Of the largest trees, a note before the record, and the first of the latest notes.
    top = (min if 'the smallest checkpoint is used' in rules else max)(size(item) for item in everything)

    def first_of(count):
        named = [item for item in signed if size(item) == count]
        return max(named, key=lambda item: item[2]) if named else everything[-1]

    place, largest, _ = first_of(top)
    conflicts = []
    for item in everything:
        other = first_of(size(item))
        if item[1] is None:
            conflicts.append((item[0], place, None))
        elif item[1] != other[1]:
            conflicts.append((item[0], other[0], None))
    faults = []
    if not conflicts:
        for i, tree, _ in everything:
            if 0 < len(tree) < top and 'other sizes are not compared' not in rules:
                try:
                    compare(largest, tree)
                except Refused as error:
                    faults.append(error)
                    if 'a fault ends the comparison' in rules:
                        break
                    continue
                if largest[:len(tree)] != tree:
                    conflicts.append((i, place, len(tree)))
    if conflicts and not ('a fault comes before a conflict' in rules and faults):
        return 'INCONSISTENT', place, conflicts, None
    if faults:
        raise faults[-1 if 'the last fault is given' in rules else 0]
    latest = max(time for _, _, time in everything)
    if 'the time is not raised' in rules and record is not None:
        latest = record[1]
    if record is not None and len(record[0]) == top and record[1] == latest:
        return 'CURRENT', place, [], None
    return 'BEHIND', place, [], (largest, latest)


# The corpus.
trees, disk_of, by_root = {}, {}, {follow.EMPTY: ()}
for name, appends in restore['trees'].items():
    entries, disk_of[name] = (), {}
    for who, count in appends:
        entries += tuple(f'{prefix}{who}-{i}'.encode() for i in range(count))
        for path, octets in tiles_of(entries).items():
            assert disk_of[name].setdefault(path, octets) == octets
    trees[name] = by_root[range_hash(entries)] = entries
checkpoints = {**restore['checkpoints'], **vector['checkpoints']}
keys = {**rotation['keys'], **restore['keys'], **vector['keys']}
texts = {**policies['lines'], **{name: line['text'] for source in (rotation, restore, vector) for name, line in source['lines'].items()}}


def key_of(name):
    if name in keys:
        return shared.verifier_key(follow.verifier_text(keys[name]).encode(), keys[name]['role'])
    return shared.verifier_key(policies['vkeys'][name].encode(), 'log')


for name, line in vector['lines'].items():
    key, item, payload = key_of(line['key']), checkpoints[line['checkpoint']], follow.split_line(line['text'])
    assert payload[:2] == key[:2] and int.from_bytes(payload[2][:8], 'big') == line['timestamp'] and key[2] == 'ml-dsa-87'
    right = not line.get('damaged', False) and line['timestamp'] != 0
    assert follow.signs(key, {**item, 'root': bytes.fromhex(item['rootHex'])}, payload[2]) is right, name


def note_of(value):
    if 'text' in value:
        return value['text']
    item = checkpoints[value['checkpoint']]
    body = policies['bodies'].get(value['checkpoint']) or \
        f"{item['origin']}\n{item['size']}\n{shared.base64.b64encode(bytes.fromhex(item['rootHex'])).decode()}\n"
    return body + '\n' + ''.join(texts[line] for line in value['lines'])


def valid_lines(checkpoint, lines, wanted):
    """The lines that one of these keys signed, in the order of the keys."""
    return [text for key in wanted for text, line in lines if key[:2] == line[:2] and follow.signs(key, checkpoint, line[2])]


def read_note(place, text, own_keys):
    body, gap, tail = text.partition('\n\n')
    if not gap:
        raise Refused('WITNESS_RESTORE_NOTE', note=place, fault='CHECKPOINT_ENCODING')
    origin, size, encoded = body.split('\n')[:3]
    checkpoint = {'origin': origin, 'size': int(size), 'root': shared.strict_base64(encoded), 'body': body + '\n'}
    lines = [(line, follow.split_line(line)) for line in tail.splitlines(keepends=True)]
    own = valid_lines(checkpoint, lines, own_keys)
    if not own:
        raise Refused('WITNESS_RESTORE_NOTE', note=place, fault='MONITOR_WITNESS_SIGNATURE')
    return checkpoint, lines, own, max(int.from_bytes(follow.split_line(line)[2][:8], 'big') for line in own)


def monitor_note(checkpoint, lines, own, logs):
    extended = checkpoint['body'].count('\n') > 3
    kept = valid_lines(checkpoint, lines, [key for key in logs if key[2] == 'ed25519' or not extended])
    if not kept:
        return None
    every = list(dict.fromkeys(kept + own))
    text = checkpoint['body'] + '\n' + ''.join(every)
    names = {line: name for name, line in texts.items()}
    return {'sha256': sha(text.encode()).hex(), 'lines': [names[line] for line in every]}


def change(octets, name):
    if octets is None or name is None:
        return octets
    if name == 'flip':
        return octets[:-1] + bytes([octets[-1] ^ 1])
    if name == 'cut':
        return octets[:-32]
    assert name == 'missing'


def derive(case, rules=()):
    disk, known_tiles, reads, stored = {}, {}, [], case['record']
    for name in case['written']:
        disk.update(disk_of[name])

    def read(path):
        if path not in known_tiles:
            reads.append(path)
            known_tiles[path] = Refused('WITNESS_RESTORE_READ', path=path) if case.get('changes', {}).get(path) == 'throw' else change(disk.get(path), case.get('changes', {}).get(path))
        if isinstance(known_tiles[path], Refused):
            raise known_tiles[path]
        return known_tiles[path]

    try:
        signed = [read_note(i, note_of(note), [key_of(name) for name in case['witness']]) for i, note in enumerate(case['notes'])]
        origin = signed[0][0]['origin']
        for i, (checkpoint, *_) in enumerate(signed):
            if checkpoint['origin'] != origin:
                raise Refused('WITNESS_RESTORE_ORIGIN', note=i)
        if case['logs'] is None:
            raise Refused('WITNESS_RESTORE_ORIGIN', note=0)
        if stored is not None and 'fault' in stored:
            raise Refused('WITNESS_RESTORE_RECORD')
        given = [(item[0]['size'], item[0]['root'], item[3]) for item in signed]
        if stored is not None:
            item = checkpoints[stored['checkpoint']]
            assert item['origin'] == origin
            given.append((item['size'], bytes.fromhex(item['rootHex']), stored['timestamp']))
        # The tree of the policy corpus has one entry that is not known; its root stands for it.
        known = [(None if size == 0 and node != follow.EMPTY else by_root.get(node, (node,)), time) for size, node, time in given]
        assert all(tree is None or len(tree) == size for (tree, _), (size, _, _) in zip(known, given))
        result, place, conflicts, following = check_witness(known[-1] if stored is not None else None, known[:len(signed)],
                                                            lambda largest, tree: compare_tiles(largest, tree, read), rules)
        size, node, _ = given[-1 if place is None else place]
        found = []
        for i, other, computed in conflicts:
            evidence = None
            if i is not None and other is not None and i != other:
                evidence = {'notes': [i, other], 'computedRootHex': None, 'proof': []}
                if computed is not None:
                    tree = known[place][0]
                    proof = [range_hash(tree[lo:hi]) for lo, hi in follow.proof_ranges(0, len(tree), computed)]
                    first = range_hash(tree[:computed])
                    assert follow.holds(computed, len(tree), first, range_hash(tree), proof) and first != given[i][1]
                    evidence.update(computedRootHex=first.hex(), proof=[item.hex() for item in proof])
            found.append({'note': i, 'evidence': evidence})
        # The latest checkpoint of the largest tree that keeps a log line.
        logs = [key_of(name) for name in case['logs']]
        notes = [monitor_note(*item[:3], logs) for item in sorted(signed, key=lambda item: -item[3]) if item[0]['size'] == size]
        next_record = following and {
            'origin': origin, 'size': str(size), 'rootHex': node.hex(), 'timestamp': str(following[1]),
            'monitorNote': next(filter(None, notes), None)}
        return {'result': result, 'largest': {'size': str(size), 'rootHex': node.hex(), 'note': place},
                'next': next_record, 'conflicts': found, 'reads': reads}
    except Refused as error:
        return {**error.answer, 'reads': reads}


for case in vector['cases']:
    outcome = derive(case)
    given = {key: value for key, value in case.items() if key not in ('id', 'witness', 'logs', 'record', 'notes', 'written', 'changes', 'expected')}
    assert outcome == given, (case['id'], outcome)
    assert case['expected'] == outcome.get('result', '_'.join(filter(None, [outcome.get('code'), outcome.get('fault')]))), case['id']
assert len({case['id'] for case in vector['cases']}) == 80


def random_order(seed, rules=()):
    """One witness of a log that can fork, with a clock that can go back and copies of the
    record. Returns the first broken property and the results of the check."""
    pick, released, copies, seen = random.Random(seed), [], [None], set()
    record, clock, serial, grown = None, 100, 0, [()]
    for _ in range(16):
        if pick.random() < 0.25:
            record = pick.choice(copies)
            # Without a released cosignature there is nothing to compare with.
            if released and 'the record is not checked' not in rules:
                top, late = max(released, key=lambda item: len(item[0])), max(released, key=lambda item: item[1])
                needed = [top, late]
                if 'the largest checkpoint is not given' in rules:
                    needed = [item for item in released if len(item[0]) < len(top[0])] or needed
                if 'the latest checkpoint is not given' in rules:
                    needed = [item for item in released if len(item[0]) == len(top[0])][:1]
                notes = needed + [item for item in released if not rules and pick.random() < 0.3]
                pick.shuffle(notes)
                result, _, _, following = check_witness(record, notes, lambda *_: None, rules)
                seen.add(result)
                if result == 'INCONSISTENT':
                    # The witness must not sign again.
                    return None, seen
                if result == 'BEHIND':
                    record = following
        clock += pick.choice([-8, 0, 1, 5, 5, 5])
        # The log extends one of its trees, or a client sends one that is there already.
        if pick.random() < 0.6:
            serial += 1
            base = pick.choice(grown)
            grown.append(base[:pick.randint(0, len(base))] + tuple((serial, i) for i in range(pick.randint(1, 3))) if pick.random() < 0.3
                         else max(grown, key=len) + ((serial, 0),))
        tree = pick.choice(grown[-4:])
        size = 0 if record is None else len(record[0])
        # The proof of the client holds only if the stored tree is a prefix.
        if len(tree) < size or record is not None and (tree[:size] != record[0] or clock < record[1]):
            continue
        # A process can stop after it has stored the record and before it answers.
        record = (tree, clock)
        if pick.random() < 0.3:
            copies.append(record)
        if pick.random() < 0.15:
            continue
        for old, time in released:
            if tree[:len(old)] != old[:len(tree)]:
                return 'two trees', seen
            if len(tree) < len(old):
                return 'size', seen
            if clock < time:
                return 'time', seen
        released.append((tree, clock))
    return None, seen


if __name__ == '__main__':
    results = [random_order(seed) for seed in range(5000)]
    assert not any(broken for broken, _ in results)
    assert set().union(*(seen for _, seen in results)) == {'CURRENT', 'BEHIND', 'INCONSISTENT'}
    found = {}
    for rule in ('the record is not checked', 'the largest checkpoint is not given', 'the latest checkpoint is not given',
                 'the smallest checkpoint is used', 'other sizes are not compared', 'the time is not raised'):
        broken = [random_order(seed, (rule,))[0] for seed in range(5000)]
        found[rule] = sum(item is not None for item in broken)
        assert found[rule], rule
        if rule == 'the record is not checked':
            assert set(broken) == {None, 'two trees', 'size', 'time'}
    print(f"witness-restore vectors verified: {len(vector['cases'])} cases; 5000 random orders keep the property; broken orders of 5000: "
          + '; '.join(f'{rule}: {count}' for rule, count in found.items()))
