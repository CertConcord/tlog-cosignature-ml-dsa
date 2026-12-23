#!/usr/bin/env python3
"""Independently check vectors/tlog-tiles.json with the standard library only.

Tile files are rebuilt from their records or coordinates by the formulas of C2SP
tlog-tiles v1.0.0. Proofs in record trees come from the leaf hashes, not from tiles.
Every accepted proof is also run through the MTC draft-09 Section 4.4.3 steps, and
each outcome is derived before it is compared with the stored one.
"""

import functools
import hashlib
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/tlog-tiles.json').read_bytes())
sha = lambda data: hashlib.sha256(data).digest()
join = lambda left, right: sha(b'\x01' + left + right)
U64 = 2**64 - 1


class Refused(Exception):
    pass


def need(condition, code, path=None):
    if not condition:
        raise Refused(code, path)


def below(n):
    """Largest power of two smaller than n."""
    return 1 << ((n - 1).bit_length() - 1)


@functools.cache
def record_range(lo, hi):
    if hi - lo == 1:
        return sha(b'\0' + (vector['recordPrefixAscii'] + str(lo)).encode())
    middle = lo + below(hi - lo)
    return join(record_range(lo, middle), record_range(middle, hi))


def parse_path(path):
    match = re.fullmatch(r'tile/(0|[1-9][0-9]?)/((?:x[0-9]{3}/)*)([0-9]{3})(?:\.p/([1-9][0-9]{0,2}))?', path)
    need(match, 'TLOG_TILES_PATH')
    index = int(re.sub('[x/]', '', match[2]) + match[3])
    need(int(match[1]) <= 63 and not match[2].startswith('x000') and index < 2**56 and int(match[4] or 1) <= 255, 'TLOG_TILES_PATH')
    return int(match[1]), index, int(match[4] or 256)


def tile_path(level, index, width):
    text = f'{index % 1000:03}'
    while index := index // 1000:
        text = f'x{index % 1000:03}/' + text
    return f'tile/{level}/{text}' + ('' if width == 256 else f'.p/{width}')


def fold(hashes):
    while len(hashes) > 1:
        hashes = [join(hashes[i], hashes[i + 1]) for i in range(0, len(hashes), 2)]
    return hashes[0]


def subtree_ranges(lo, hi, start, end, known=True):
    """MTC draft-09 Section 4.4 subtree consistency proof, as leaf ranges."""
    if (lo, hi) == (start, end):
        return [] if known else [(lo, hi)]
    middle = lo + below(hi - lo)
    if end <= middle:
        return subtree_ranges(lo, middle, start, end, known) + [(middle, hi)]
    if start >= middle:
        return subtree_ranges(middle, hi, start, end, known) + [(lo, middle)]
    return subtree_ranges(middle, hi, middle, end, False) + [(lo, middle)]


def pieces(lo, hi):
    """Complete ranges of [lo, hi), read from the bits of its length."""
    for bit in reversed(range(64)):
        if (hi - lo) >> bit & 1:
            yield lo, bit
            lo += 1 << bit


def needed(size, start, end):
    """All partial tiles of the size, then the full tiles and their ancestors."""
    partial = [(level, size >> 8 * level + 8, (size >> 8 * level) % 256) for level in range(8)]
    partial = [item for item in partial if item[2]]
    full = set()
    for lo, hi in [(start, end)] + subtree_ranges(0, size, start, end):
        for first, bit in pieces(lo, hi):
            level, index = bit // 8, first >> 8 * (bit // 8) + 8
            while (index + 1) << 8 * level + 8 <= size:
                full.add((level, index, 256))
                level, index = level + 1, index >> 8
    return sorted(partial, key=lambda item: -item[0]) + sorted(full, key=lambda item: (-item[0], item[1]))


def build(case, tiles):
    chosen, files = {}, {}
    records = case['tree'] == 'records'

    def entry(level, index):
        if records:
            return record_range(index << 8 * level, index + 1 << 8 * level)
        return chosen.get((level, index)) or sha(f"{vector['chosenPrefixAscii']}{level}-{index}".encode())

    for level, index, width in sorted(tiles):
        hashes = [entry(level, 256 * index + i) for i in range(width)]
        files[tile_path(level, index, width)] = b''.join(hashes)
        if width == 256:
            chosen[level + 1, index] = fold(hashes)
    return files


def range_hash(files, size, lo, hi):
    """Hash of [lo, hi) from tile bytes."""
    parts = []
    for first, bit in pieces(lo, hi):
        level = bit // 8
        at, count = first >> 8 * level, 1 << bit % 8
        width = min(256, (size >> 8 * level) - (at >> 8 << 8))
        data = files[tile_path(level, at >> 8, width)]
        parts.append(fold([data[32 * i:32 * i + 32] for i in range(at % 256, at % 256 + count)]))
    result = parts.pop()
    while parts:
        result = join(parts.pop(), result)
    return result


def consistent(start, end, node, size, tree_root, proof):
    """MTC draft-09 Section 4.4.3."""
    if start == end:
        return not proof and node == sha(b'')
    fn, sn, tn, proof = start, end - 1, size - 1, list(proof)
    while fn != sn and (sn == tn or sn & 1):
        fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    fr = sr = node if fn == sn else proof.pop(0)
    for item in proof:
        if tn == 0:
            return False
        if sn & 1 or sn == tn:
            fr = join(item, fr) if fn < sn else fr
            sr = join(item, sr)
            while not sn & 1:
                fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
        else:
            sr = join(sr, item)
        fn, sn, tn = fn >> 1, sn >> 1, tn >> 1
    return tn == 0 and fr == node and sr == tree_root


def change(files, tree_root, changes):
    files = dict(files)
    flip = lambda data, at: data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
    for item in changes:
        if 'flip' in item:
            files[item['flip']] = flip(files[item['flip']], item['at'])
        elif 'swap' in item:
            a, b = item['swap']
            files[a], files[b] = files[b], files[a]
        elif 'drop' in item:
            del files[item['drop']]
        elif 'resize' in item:
            files[item['resize']] = (files[item['resize']] + bytes(64))[:item['bytes']]
        elif 'add' in item:
            files[item['add']] = bytes(item['bytes'])
        elif 'full' in item:
            path, width = item['full'].split('.p/')
            files[path] = files[item['full']] + b''.join(sha(f"{item['fill']}{i}".encode()) for i in range(256 - int(width)))
            if not item.get('keep'):
                del files[item['full']]
        else:
            tree_root = flip(tree_root, item['root'])
    return files, tree_root


def prove(size, tree_root, start, end, tiles, supplied):
    need(size or tree_root == sha(b''), 'TLOG_TILES_ROOT')
    names = {tile_path(*tile): tile for tile in tiles}
    for level, index, width in tiles:
        names[tile_path(level, index, 256)] = level, index, width
    files = {}
    for path, data in supplied.items():
        need(path in names and tile_path(*names[path]) not in files, 'TLOG_TILES_UNREQUESTED', path)
        level, index, width = names[path]
        need(len(data) == 32 * (width if '.p/' in path else 256), 'TLOG_TILES_LENGTH', path)
        files[tile_path(level, index, width)] = data[:32 * width]
    for tile in tiles:
        need(tile_path(*tile) in files, 'TLOG_TILES_MISSING', tile_path(*tile))
    if start == end:
        return sha(b''), []
    if (start, end) == (0, size):
        return tree_root, []
    need(range_hash(files, size, 0, size) == tree_root, 'TLOG_TILES_ROOT')
    for level, index, width in tiles:
        if width == 256:
            up = min(256, (size >> 8 * level + 8) - (index >> 8 << 8))
            above = files[tile_path(level + 1, index >> 8, up)]
            data = files[tile_path(level, index, 256)]
            at = 32 * (index % 256)
            need(fold([data[i:i + 32] for i in range(0, 8192, 32)]) == above[at:at + 32], 'TLOG_TILES_ROOT', tile_path(level, index, 256))
    return range_hash(files, size, start, end), [range_hash(files, size, *item) for item in subtree_ranges(0, size, start, end)]


kinds = {}
for case in vector['cases']:
    outcome, where, result = 'VALID', None, None
    try:
        if case['kind'] == 'path':
            level, index, width = parse_path(case['path'])
            assert case['tile'] == {'level': level, 'index': str(index), 'width': width}, case['id']
            assert tile_path(level, index, width) == case['path'], case['id']
        else:
            size, start, end = (int(case[name]) for name in ('size', 'start', 'end'))
            span = 1 << (end - start - 1).bit_length() if end - start > 1 else 1
            need(0 <= start <= end <= size <= U64 and start % span == 0, 'TLOG_TILES_RANGE')
            tiles = [] if start == end or (start, end) == (0, size) else needed(size, start, end)
            files = build(case, tiles)
            assert [{'path': tile_path(*tile), 'sha256': sha(files[tile_path(*tile)]).hex()}
                    for tile in tiles] == case['required'], case['id']
            if case['tree'] == 'records':
                tree_root = record_range(0, size) if size else sha(b'')
            else:
                tree_root = range_hash(files, size, 0, size)
            assert tree_root.hex() == case['rootHex'], case['id']
            supplied, used_root = change(files, tree_root, case.get('changes', []))
            node, proof = prove(size, used_root, start, end, tiles, supplied)
            if case['tree'] == 'records' and start != end:
                assert node == record_range(start, end), case['id']
                assert proof == [record_range(*item) for item in subtree_ranges(0, size, start, end)], case['id']
            assert consistent(start, end, node, size, tree_root, proof), case['id']
            result = {'rootHex': node.hex(), 'proofHex': [item.hex() for item in proof]}
    except Refused as error:
        outcome, where = error.args
    assert (outcome, where) == (case['expected'], case.get('errorPath')), (case['id'], outcome, where)
    assert result == case.get('result'), case['id']
    kinds[case['kind']] = kinds.get(case['kind'], 0) + 1
print('tlog-tiles vectors verified', kinds)
