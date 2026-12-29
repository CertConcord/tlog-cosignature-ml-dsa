#!/usr/bin/env python3
"""Independently check tlog-restore.json and tlog-restore-{same-size,null-state,removed-files}.json.

A model of the check, written from section 9 of the draft, derives the result of each case,
the files that it reads and the evidence. Every tree is rebuilt from its entries, and a file
is right if it is the one of that tree. Policies and signatures use the helpers of
tools/verify-checkpoint-follow-vectors.py, and removed files the rule of
tools/verify-tlog-removable-files-vectors.py. The model also runs random orders of appends,
stops, copies of the state and restores. After each signature, all signed trees must be
consistent and must have their own files. Models with one rule changed must break this.
"""

import functools
import hashlib
import importlib.util
import json
import random
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
spec = importlib.util.spec_from_file_location('verify_removable', root / 'tools/verify-tlog-removable-files-vectors.py')
removable = importlib.util.module_from_spec(spec)
spec.loader.exec_module(removable)
shared, sha, join = follow.shared, follow.sha, follow.join
vector = json.loads((root / 'vectors/tlog-restore.json').read_bytes())
same_size, null_state, removed_files = (json.loads((root / f'vectors/tlog-restore-{name}.json').read_bytes()) for name in ('same-size', 'null-state', 'removed-files'))
for item in (same_size, null_state, removed_files):
    (source, expected), = item['sourceVectors'].items()
    assert source == 'vectors/tlog-restore.json' and hashlib.sha256((root / source).read_bytes()).hexdigest() == expected
(source, expected), = vector['sourceVectors'].items()
data = (root / source).read_bytes()
assert sha(data).hex() == expected
policies = json.loads(data)
prefix = vector['recordPrefixAscii']


# Trees are tuples of entries. A smaller tree is a prefix if its tuple is one.
def hash_of(entries):
    if len(entries) < 2:
        return sha(b'\0' + entries[0]) if entries else follow.EMPTY
    k = follow.largest_split(len(entries))
    return join(range_hash(entries[:k]), range_hash(entries[k:]))


range_hash = functools.lru_cache(None)(hash_of)
bundle_path = lambda index, width: follow.tile_path('entries', index, width)


def files_of(size):
    """Every path of a tree of this size, with its level (None for a bundle), index and width."""
    result = {}
    for level in [None, *range(8)]:
        count = size if level is None else size >> 8 * level
        for index in range((count + 255) // 256):
            width = min(256, count - 256 * index)
            result[bundle_path(index, width) if level is None else follow.tile_path(level, index, width)] = (level, index, width)
    return result


def covered(entries, place):
    """The entries under each hash of a tile, or in a bundle."""
    level, index, width = place
    step = 256 ** (level or 0)
    return [entries[(256 * index + i) * step:(256 * index + i + 1) * step] for i in range(width)]


def content(entries, place):
    parts = covered(entries, place)
    if place[0] is None:
        return b''.join(len(part[0]).to_bytes(2, 'big') + part[0] for part in parts)
    return b''.join(range_hash(part) for part in parts)


def split_bundle(octets):
    entries, at = [], 0
    while at + 2 <= len(octets):
        end = at + 2 + int.from_bytes(octets[at:at + 2], 'big')
        entries.append(octets[at + 2:end])
        at = end
    return entries if at == len(octets) else None


class Refused(Exception):
    def __init__(self, code, **extra):
        super().__init__(code)
        self.answer = {'code': code, **extra}


class Bytes:
    """Files of the corpus. `size` is that of the tree which the file is for."""

    def form(self, octets, place, path):
        if place[0] is None:
            if len(split_bundle(octets) or []) != place[2]:
                raise Refused('TLOG_TILES_ENTRIES', path=path)
        elif len(octets) != 32 * place[2]:
            raise Refused('TLOG_TILES_LENGTH', path=path)

    def equal(self, octets, entries, place):
        return octets == content(entries, place)

    def bad_entry(self, octets, entries, place):
        first = 256 * place[1]
        return next(first + i for i, entry in enumerate(split_bundle(octets)) if entry != entries[first + i])


class Abstract:
    """Files of the random orders: a file is the list of the entries that it covers."""

    def form(self, octets, place, path):
        assert len(octets) == place[2]

    def equal(self, octets, entries, place):
        return octets == covered(entries, place)


def check_files(paths, entries, read, kind):
    """The files at these paths of the tree `entries`: form, presence, tiles, bundles."""
    places = files_of(len(entries))
    found = {path: read(path) for path in paths}
    for path, octets in found.items():
        if octets is not None:
            kind.form(octets, places[path], path)
    for path, octets in found.items():
        if octets is None:
            raise Refused('TLOG_TILES_MISSING', path=path)
    # A partial tile is checked against the root only, so the fault names no path.
    tiles = [path for path in paths if places[path][0] is not None]
    for full in (False, True):
        for path in tiles:
            if (places[path][2] == 256) is full and not kind.equal(found[path], entries, places[path]):
                raise Refused('TLOG_TILES_ROOT', **({'path': path} if full else {}))
    for path in paths:
        if places[path][0] is None and not kind.equal(found[path], entries, places[path]):
            raise Refused('TLOG_TILES_ENTRY_HASH', path=path, index=str(kind.bad_entry(found[path], entries, places[path])))


def check_state(state, pending, notes, read, kind, rules=()):
    """The three steps of the draft. `state` and `notes` are trees. A tree of size zero with
    another root is given as None. Returns the result, the place of the largest tree, the
    conflicts as (place, place of the other tree, computed size or None) and the next state."""
    size = lambda tree: 0 if tree is None else len(tree)
    everything = [*enumerate(notes), (None, state)]
    pick = min if 'the smallest checkpoint is used' in rules else max
    place, largest = pick(everything[:-1], key=lambda item: size(item[1]))
    if size(state) > size(largest):
        place, largest = None, state
    conflicts = []
    for i, tree in everything:
        j, other = next(item for item in everything if size(item[1]) == size(tree))
        if tree is None:
            conflicts.append((i, place, None))
        elif tree != other:
            conflicts.append((i, j, None))
    known, faults = {}, []

    def read_once(path):
        if path not in known:
            try:
                known[path] = pending[path] if state == largest and path in pending else read(path)
            except Refused as error:
                known[path] = error
        if isinstance(known[path], Refused):
            raise known[path]
        return known[path]

    if not conflicts and 'other sizes are not compared' not in rules:
        for i, tree in everything:
            if 0 < len(tree) < len(largest):
                try:
                    check_files(follow.tiles_for(len(largest), len(tree)), largest, read_once, kind)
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
    if size(state) == size(largest) or 'an older state is accepted' in rules:
        return 'CURRENT', place, [], None
    width = len(largest) % 256
    paths = [*follow.tiles_of(len(largest), []), *([bundle_path(len(largest) // 256, width)] if width else [])]
    check_files(paths, largest, read_once, kind)
    return 'BEHIND', place, [], largest


# The corpus.
trees, by_root = {}, {}
for name, appends in vector['trees'].items():
    trees[name] = [()]
    for who, count in appends:
        trees[name].append(trees[name][-1] + tuple(f'{prefix}{who}-{i}'.encode() for i in range(count)))
    by_root[range_hash(trees[name][-1])] = trees[name][-1]
by_root[follow.EMPTY] = ()
for name, item in vector['checkpoints'].items():
    entries = by_root.get(bytes.fromhex(item['rootHex']))
    assert name == 'empty-other-root' or len(entries) == item['size'], name
    assert name not in trees or entries == trees[name][-1], name
vkeys = {**policies['vkeys'], **{name: follow.verifier_text(key) for name, key in vector['keys'].items()}}
texts = {**policies['lines'], **{name: line['text'] for name, line in vector['lines'].items()}}
for name, line in vector['lines'].items():
    key = shared.verifier_key(vkeys[line['key']].encode(), vector['keys'][line['key']]['role'])
    item = vector['checkpoints'][line['checkpoint']]
    payload = follow.split_line(line['text'])
    assert payload[:2] == (key[0], key[1]) and int.from_bytes(payload[2][:8], 'big') == line['timestamp'] and key[2] == 'ml-dsa-87'
    assert follow.signs(key, {**item, 'root': bytes.fromhex(item['rootHex'])}, payload[2]) is not line.get('damaged', False), name


def note_of(value):
    if 'text' in value:
        return value['text']
    item = vector['checkpoints'].get(value['checkpoint'])
    body = policies['bodies'][value['checkpoint']] if item is None else \
        f"{item['origin']}\n{item['size']}\n{shared.base64.b64encode(bytes.fromhex(item['rootHex'])).decode()}\n"
    return body + '\n' + ''.join(texts[line] for line in value['lines'])


def signed_tree(place, text, logs):
    """The origin, size and root of a note with a valid line of one listed log key."""
    body, gap, tail = text.partition('\n\n')
    if not gap:
        raise Refused('TLOG_RESTORE_NOTE', note=place, fault='CHECKPOINT_ENCODING')
    origin, size, encoded = body.split('\n')[:3]
    checkpoint = {'origin': origin, 'size': int(size), 'root': shared.strict_base64(encoded), 'body': body + '\n'}
    lines = [follow.split_line(line) for line in tail.splitlines(keepends=True)]
    if not any(key[0] == origin and key[:2] == line[:2] and follow.signs(key, checkpoint, line[2]) for key in logs for line in lines):
        raise Refused('TLOG_RESTORE_NOTE', note=place, fault='CHECKPOINT_FOLLOW_LOG_SIGNATURE')
    return origin, int(size), checkpoint['root']


def change(octets, name, path):
    if name == 'throw':
        raise Refused('TLOG_RESTORE_READ', path=path)
    if octets is None or name is None:
        return octets
    if name == 'flip':
        return octets[:-1] + bytes([octets[-1] ^ 1])
    if name == 'cut':
        return octets[:-32] if '/entries/' not in path else octets[:-2 - len(split_bundle(octets)[-1])]
    assert name == 'missing'


def derive(case, rules=()):
    lines = ''.join(re.sub(r'<([a-z0-9-]+)>', lambda match: vkeys[match[1]], line) + '\n' for line in case['policy'])
    logs, stored, disk, reads, notes = shared.parse_policy(lines.encode())[0], case['state'], {}, [], [note_of(note) for note in case['notes']]
    for name in case['written']:
        for old, new in zip(trees[name], trees[name][1:]):
            before = files_of(len(old))
            disk.update({path: content(new, place) for path, place in files_of(len(new)).items() if path not in before})

    extra = {}
    if 'removedBySize' in case:
        code, gone = removable.removable(int(case['removedBySize']), list(disk))
        assert code == 'VALID'
        # The order of the paths in the vector is that of the writes.
        extra['removed'] = sorted(gone)
        for path in gone:
            del disk[path]

    def read(path):
        reads.append(path)
        return change(disk.get(path), case.get('changes', {}).get(path), path)

    try:
        pending = {}
        if stored is None:
            state = (0, follow.EMPTY)
        elif 'tree' in stored:
            if 'fault' in stored:
                raise Refused('TLOG_RESTORE_STATE')
            old, new = trees[stored['tree']][-2:]
            state = (len(new), range_hash(new))
            if stored.get('pending'):
                pending = {path: content(new, place) for path, place in files_of(len(new)).items() if path not in files_of(len(old))}
        else:
            state = (int(stored['size']), bytes.fromhex(stored['rootHex']))
            if state[0] == 0 and state[1] != follow.EMPTY:
                raise Refused('TLOG_RESTORE_STATE')
        signed = [signed_tree(i, text, logs) for i, text in enumerate(notes)]
        for i, (origin, _, _) in enumerate(signed):
            if origin != signed[0][0]:
                raise Refused('TLOG_RESTORE_ORIGIN', note=i)
        given = [*(item[1:] for item in signed), state]
        # A tree of the policy corpus has one entry that is not known; its root stands for it.
        known = [None if size == 0 and node != follow.EMPTY else by_root.get(node, (node,)) for size, node in given]
        assert all(tree is None or len(tree) == size for tree, (size, _) in zip(known, given))
        result, place, conflicts, following = check_state(known[-1], pending, known[:-1], read, Bytes(), rules)
        size, node = given[-1 if place is None else place]
        found = []
        for i, other, computed in conflicts:
            evidence = None
            if i is not None and other is not None and i != other:
                evidence = {'notes': [i, other], 'computedRootHex': None, 'proof': []}
                if computed is not None:
                    tree = known[place]
                    proof = [range_hash(tree[lo:hi]) for lo, hi in follow.proof_ranges(0, len(tree), computed)]
                    first = range_hash(tree[:computed])
                    assert follow.holds(computed, len(tree), first, range_hash(tree), proof) and first != given[i][1]
                    evidence.update(computedRootHex=first.hex(), proof=[item.hex() for item in proof])
            found.append({'note': i, 'evidence': evidence})
        describe = lambda size, node: {'size': str(size), 'rootHex': node.hex()}
        return {'result': result, 'largest': {**describe(size, node), 'note': place},
                'next': following and describe(len(following), range_hash(following)), 'conflicts': found, 'reads': reads, **extra}
    except Refused as error:
        return {**error.answer, 'reads': reads, **extra}


cases = [*vector['cases'], *same_size['cases'], *null_state['cases'], *removed_files['cases']]
for case in cases:
    outcome = derive(case)
    given = {key: value for key, value in case.items() if key not in ('id', 'policy', 'state', 'notes', 'written', 'changes', 'removedBySize', 'expected')}
    if 'removed' in given:
        given['removed'] = sorted(given['removed'])
    assert outcome == given, (case['id'], outcome)
    assert case['expected'] == outcome.get('result', '_'.join(filter(None, [outcome.get('code'), outcome.get('fault')]))), case['id']
assert (len(vector['cases']), len(same_size['cases']), len(null_state['cases']), len(removed_files['cases']), len({case['id'] for case in cases})) == (68, 5, 2, 8, 83)


def random_order(seed, rules=()):
    """One log process that can stop at each step, and copies of its state."""
    pick, disk, signed, copies, seen = random.Random(seed), {}, [], [(None, {})], set()
    state, pending, serial = (), {}, 0
    for _ in range(14):
        if pick.random() < 0.3:
            stored, pending = pick.choice(copies)
            state, pending = stored or (), dict(pending)
            # Without a signed checkpoint there is nothing to compare with.
            if signed and 'the state is not checked' not in rules:
                top = max(signed, key=len)
                notes = [tree for tree in signed if tree != top and pick.random() < 0.5] + [top]
                if 'the largest checkpoint is not given' in rules:
                    notes = [tree for tree in signed if tree != top] or notes
                pick.shuffle(notes)
                try:
                    result, _, _, following = check_state(state, pending, notes, disk.get, Abstract(), rules)
                except Refused:
                    result = 'NO_RESULT'
                seen.add(result)
                if result in ('INCONSISTENT', 'NO_RESULT'):
                    # This copy is of no use. Without a state the log continues from the
                    # checkpoints, whose files must be there.
                    state, pending = (), {}
                    try:
                        result, _, _, following = check_state(state, pending, notes, disk.get, Abstract(), rules)
                    except Refused:
                        return 'files', seen
                if result == 'BEHIND':
                    state = following
                    pending = pending if 'files of the old state are kept' in rules else {}
        stop = pick.randrange(12)
        disk.update(pending)
        pending = {}
        if stop == 0:
            continue
        count = pick.choice([0, 1, 1, 2, 60, 250])
        if count:
            serial += 1
            before = files_of(len(state))
            state = state + tuple((serial, i) for i in range(count))
            pending = {path: covered(state, place) for path, place in files_of(len(state)).items() if path not in before}
        if pick.random() < 0.4:
            copies.append((state, dict(pending)))
        if stop == 1:
            continue
        for path in list(pending):
            disk[path] = pending[path]
            if stop == 2 and pick.random() < 0.5:
                break
        if stop == 2:
            continue
        pending = {}
        if stop == 3 or not state:
            continue
        if state not in signed:
            signed.append(state)
        if pick.random() < 0.3:
            copies.append((state, {}))
        for tree in signed:
            if any(a[:len(b)] != b for a, b in ((tree, state), (state, tree)) if len(a) >= len(b)):
                return 'fork', seen
            if any(disk[path] != covered(tree, place) for path, place in files_of(len(tree)).items() if path in disk or tree is state):
                return 'files', seen
    return None, seen


if __name__ == '__main__':
    results = [random_order(seed) for seed in range(5000)]
    assert not any(broken for broken, _ in results)
    assert set().union(*(seen for _, seen in results)) == {'CURRENT', 'BEHIND', 'INCONSISTENT', 'NO_RESULT'}
    found = {}
    for rule in ('the state is not checked', 'the largest checkpoint is not given', 'an older state is accepted',
                 'the smallest checkpoint is used', 'other sizes are not compared'):
        found[rule] = sum(random_order(seed, (rule,))[0] is not None for seed in range(1000))
        assert found[rule], rule
    print(f"tlog-restore vectors verified: {len(cases)} cases; 5000 random orders keep every signed tree; broken orders of 1000: "
          + '; '.join(f'{rule}: {count}' for rule, count in found.items()))
