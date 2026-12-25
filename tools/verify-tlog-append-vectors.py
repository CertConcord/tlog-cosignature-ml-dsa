#!/usr/bin/env python3
"""Independently check vectors/tlog-append.json with the standard library only.

The new files of an append are the files of the new tree that the old tree does not have.
Each file is computed from the entries by the formulas of C2SP tlog-tiles v1.0.0, and the
root of a record tree by RFC 6962 Section 2.1 over the leaf hashes. Red controls change one
rule of the writer each, and random sizes repeat the comparison without the vectors.
"""

import hashlib
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/tlog-append.json').read_bytes())
sha = lambda data: hashlib.sha256(data).digest()
leaf = lambda entry: sha(b'\0' + entry)
framed = lambda entries: b''.join(len(entry).to_bytes(2, 'big') + entry for entry in entries)
flip = lambda data, at: data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
split_hashes = lambda data: [data[i:i + 32] for i in range(0, len(data), 32)]


class Refused(Exception):
    pass


def need(condition, code, path=None, index=None):
    if not condition:
        raise Refused(code, path, index)


def name(folder, index, width):
    text = f'{index % 1000:03}'
    while index := index // 1000:
        text = f'x{index % 1000:03}/' + text
    return f'tile/{folder}/{text}' + ('' if width == 256 else f'.p/{width}')


def merkle(hashes):
    """RFC 6962 Section 2.1 over a list of leaf hashes."""
    if not hashes:
        return sha(b'')
    if len(hashes) == 1:
        return hashes[0]
    k = 1 << ((len(hashes) - 1).bit_length() - 1)
    return sha(b'\x01' + merkle(hashes[:k]) + merkle(hashes[k:]))


KNOWN, ROOTS = {}, {}


class Tree:
    """A tree by its entries. `first_other` is the index from which the other prefix is used."""

    def __init__(self, case, size, first_other=None):
        self.sparse, self.size, self.first_other = case['tree'] == 'sparse', size, first_other
        self.zero = {int(key): value for key, value in case.get('zeroEntries', {}).items()}
        # In a sparse tree the hashes above level 0 are chosen up to the old size.
        self.chosen = int(case['size']) if self.sparse else 0
        # Trees with the same entries share their hashes.
        self.key = self.chosen if self.sparse else None, first_other, tuple(sorted(self.zero.items()))
        self.known = KNOWN.setdefault(self.key, {})

    def hash(self, level, index):
        if (level, index) not in self.known:
            self.known[level, index] = self.hash_of(level, index)
        return self.known[level, index]

    def entry(self, index):
        if index in self.zero:
            return bytes(self.zero[index])
        other = self.first_other is not None and index >= self.first_other
        return (vector['otherPrefixAscii' if other else 'recordPrefixAscii'] + str(index)).encode()

    def hash_of(self, level, index):
        if level == 0:
            return leaf(self.entry(index))
        if (index + 1) << 8 * level <= self.chosen:
            return sha(f"{vector['sparsePrefixAscii']}{level}-{index}".encode())
        return merkle([self.hash(level - 1, 256 * index + i) for i in range(256)])

    def files(self, since=0):
        """Path and content of each file, in the order bundles, level 0, level 1 and so on.

        Leaves out the full files that lie completely below `since`.
        """
        result = {}
        for folder in ['entries', *range(8)]:
            level = 0 if folder == 'entries' else folder
            count = self.size >> 8 * level
            for index in range(since >> 8 * level + 8, (count + 255) // 256):
                width = min(256, count - 256 * index)
                places = range(256 * index, 256 * index + width)
                result[name(folder, index, width)] = framed(map(self.entry, places)) if folder == 'entries' else b''.join(self.hash(level, i) for i in places)
        return result

    def root(self):
        if (self.key, self.size) not in ROOTS:
            ROOTS[self.key, self.size] = self.compute_root()
        return ROOTS[self.key, self.size]

    def compute_root(self):
        if not self.sparse:
            return merkle([self.hash(0, i) for i in range(self.size)])
        result = None
        for level in range(8):
            count = self.size >> 8 * level
            hashes = [self.hash(level, i) for i in range(count - count % 256, count)]
            while hashes:
                block = len(hashes) & -len(hashes)
                node = merkle(hashes[-block:])
                result = node if result is None else sha(b'\x01' + node + result)
                hashes = hashes[:-block]
        return result

    def required(self):
        """The partial tiles from the top level down, then the partial bundle."""
        partial = [path for path in self.files(self.size) if '.p/' in path]
        return partial[:0:-1] + partial[:1] if self.size % 256 else partial[::-1]


def root_of_edge(size, files):
    result = None
    for level in range(8):
        width = (size >> 8 * level) % 256
        hashes = split_hashes(files[name(level, size >> 8 * level + 8, width)]) if width else []
        while hashes:
            block = len(hashes) & -len(hashes)
            node = merkle(hashes[-block:])
            result = node if result is None else sha(b'\x01' + node + result)
            hashes = hashes[:-block]
    return result or sha(b'')


def split(data):
    entries, at = [], 0
    while at < len(data):
        if at + 2 > len(data):
            return None
        end = at + 2 + int.from_bytes(data[at:at + 2], 'big')
        if end > len(data):
            return None
        entries.append(data[at + 2:end])
        at = end
    return entries


def change(case, files, tree_root):
    for item in case.get('changes', []):
        path = item.get('file')
        data = files.get(path, b'')
        if 'flip' in item:
            files[path] = flip(data, item['flip'])
        elif 'drop' in item:
            del files[path]
        elif 'cut' in item:
            files[path] = data[:len(data) - item['cut']]
        elif 'appendHex' in item:
            files[path] = data + bytes.fromhex(item['appendHex'])
        elif 'swap' in item:
            entries, (a, b) = split(data), item['swap']
            entries[a], entries[b] = entries[b], entries[a]
            files[path] = framed(entries)
        elif 'full' in item:
            full, width = path.split('.p/')
            tail = [f"{item['fill']}{i}".encode() for i in range(item['full'] - int(width))]
            files[full] = data + (framed(tail) if 'entries' in full else b''.join(map(leaf, tail)))
            if not item.get('keep'):
                del files[path]
        elif 'root' in item:
            tree_root = flip(tree_root, item['root'])
        else:
            tree_root = Tree(case, int(item['rootOfSize'])).root()
    return files, tree_root


def check_old(old, tree_root, added, supplied, skip=()):
    """The checks before an append. `skip` leaves out some of them for the red controls."""
    size, required = old.size, old.required()
    need(size + len(added) < 2**64, 'TLOG_TILES_RANGE')
    for i, entry in enumerate(added):
        need(len(entry) < 65536, 'TLOG_TILES_ENTRIES', None, size + i)
    need(size or tree_root == sha(b''), 'TLOG_TILES_ROOT')
    bundle = None
    for path, data in supplied.items():
        need(path in required, 'TLOG_TILES_UNREQUESTED', path)
        width = int(path.split('.p/')[1])
        if 'entries' in path:
            bundle = split(data)
            need(bundle is not None and len(bundle) == width, 'TLOG_TILES_ENTRIES', path)
        else:
            need(len(data) == 32 * width, 'TLOG_TILES_LENGTH', path)
    for path in required:
        need(path in supplied, 'TLOG_TILES_MISSING', path)
    if 'root' not in skip:
        need(root_of_edge(size, supplied) == tree_root, 'TLOG_TILES_ROOT')
    if bundle and 'bundle' not in skip:
        hashes = split_hashes(supplied[required[-2]])
        for i, entry in enumerate(bundle):
            need(leaf(entry) == hashes[i], 'TLOG_TILES_ENTRY_HASH', required[-1], size - len(bundle) + i)


def derive(case, skip=()):
    size, results = int(case['size']), []
    if size >= 2**64:
        return {'expected': 'TLOG_TILES_RANGE'}
    first = old = Tree(case, size)
    given, tree_root = first.files(size), first.root()
    outcome = {'oldRootHex': tree_root.hex(), 'required': first.required()}
    try:
        for i, count in enumerate(case['append']):
            old = first if case.get('forkFrom') else old
            new = Tree(case, old.size + count, first.size if case.get('forkFrom') and i else None)
            files = {path: old.files(old.size)[path] for path in old.required()}
            files, used = change(case, files, old.root()) if i == 0 else (files, old.root())
            check_old(old, used, [new.entry(old.size + j) for j in range(count)], files, skip)
            before = old.files(old.size)
            made = {path: data for path, data in new.files(old.size).items() if path not in before}
            results.append({'size': str(new.size), 'rootHex': new.root().hex(), 'files': [{'path': path, 'sha256': sha(data).hex()} for path, data in made.items()]})
            old = new
    except Refused as error:
        code, path, index = error.args
        return {**outcome, 'expected': code, **({'errorPath': path} if path else {}), **({'errorIndex': str(index)} if index is not None else {})}
    return {**outcome, 'results': results, 'expected': 'VALID'}


INPUT = {'id', 'tree', 'size', 'append', 'zeroEntries', 'changes', 'written', 'forkFrom'}
short = lambda case: case['id'].removeprefix('tlog-append-')
assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 69
for case in vector['cases']:
    actual, stored = derive(case), {key: value for key, value in case.items() if key not in INPUT}
    assert actual == stored, (case['id'], actual, stored)

accepted = lambda skip: {short(case) for case in vector['cases'] if case['expected'] != 'VALID' and derive(case, skip)['expected'] == 'VALID'}
only_root = {'bad-level-1-tile', 'bad-level-2-tile', 'bad-old-root', 'bad-old-root-of-a-smaller-size', 'bad-old-root-of-a-larger-size'}
assert accepted({'root'}) == only_root, accepted({'root'})
assert accepted({'bundle'}) == {'bad-first-old-entry', 'bad-last-old-entry', 'nothing-with-a-bad-old-entry'}, accepted({'bundle'})
assert {'bad-level-0-tile', 'bad-last-hash-of-a-tile', 'nothing-with-a-bad-tile'} <= accepted({'root', 'bundle'})


def write(size, tree_root, old, added, rule=None):
    """A second writer, which carries full tiles upwards from the partial files."""
    files, hashes = {}, [leaf(entry) for entry in added]
    width = size % 256
    entries = (split(old[name('entries', size // 256, width)]) if width else []) + added
    for at in range(0, len(entries), 256):
        part = entries[at:at + 256]
        files[name('entries', size // 256 + at // 256, len(part))] = framed(part)
    edge = {}
    for level in range(8):
        index, width = size >> 8 * level + 8, (size >> 8 * level) % 256
        all_hashes, carried = (split_hashes(old[name(level, index, width)]) if width else []) + hashes, []
        for at in range(0, len(all_hashes), 256):
            part = all_hashes[at:at + 256]
            path = name(level, index + at // 256, len(part))
            if hashes:
                files[path] = b''.join(part)
            if len(part) < 256:
                edge[path] = b''.join(part)
            if len(part) == 256 or rule == 'a partial tile is hashed into the level above':
                carried.append(merkle(part))
        hashes = carried if rule != 'a full tile is not carried' else []
    if rule == 'full tiles are left out':
        files = {path: data for path, data in files.items() if '.p/' in path}
    new_size = size + len(added)
    try:
        return root_of_edge(new_size, edge), files
    except KeyError:
        return None, files


rand, RUNS = random.Random(20261224), 400
rules = {rule: 0 for rule in ('a partial tile is hashed into the level above', 'a full tile is not carried', 'full tiles are left out')}
for _ in range(RUNS):
    size, count = rand.choice([rand.randint(0, 1500), 256 * rand.randint(0, 6), 256 * rand.randint(1, 6) - 1]), rand.choice([rand.randint(1, 5), rand.randint(1, 900)])
    old, new = Tree({'tree': 'records', 'size': '0'}, size), Tree({'tree': 'records', 'size': '0'}, size + count)
    before, after = old.files(), new.files()
    wanted = new.root(), {path: data for path, data in after.items() if path not in before}
    added = [new.entry(size + i) for i in range(count)]
    assert write(size, old.root(), before, added) == wanted, (size, count)
    for rule in rules:
        rules[rule] += write(size, old.root(), before, added, rule) != wanted
assert all(changed > RUNS // 4 for changed in rules.values()), rules
print(f"tlog-append vectors verified: {len(vector['cases'])} cases; {RUNS} random appends;", '; '.join(f'{rule}: {changed} changed' for rule, changed in rules.items()))
