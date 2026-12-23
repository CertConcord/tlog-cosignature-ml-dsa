#!/usr/bin/env python3
"""Independently check vectors/tlog-entries.json with the standard library only.

Files are rebuilt from the records by the formulas of C2SP tlog-tiles v1.0.0. The
root of a record tree comes from RFC 6962 Section 2.1 over the leaf hashes, not from
tiles. Each outcome is derived before it is compared with the stored one.
"""

import functools
import hashlib
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/tlog-entries.json').read_bytes())
sha = lambda data: hashlib.sha256(data).digest()
join = lambda left, right: sha(b'\x01' + left + right)
framed = lambda entries: b''.join(len(entry).to_bytes(2, 'big') + entry for entry in entries)
MALFORMED, MISMATCH = 'TLOG_TILES_ENTRIES', 'TLOG_TILES_ENTRY_HASH'


class Refused(Exception):
    pass


def need(condition, code, path=None, index=None):
    if not condition:
        raise Refused(code, path, index)


def digits(index):
    text = f'{index % 1000:03}'
    while index := index // 1000:
        text = f'x{index % 1000:03}/' + text
    return text


def name(folder, index, width):
    return f'tile/{folder}/{digits(index)}' + ('' if width == 256 else f'.p/{width}')


def parse_path(path):
    match = re.fullmatch(r'tile/entries/((?:x[0-9]{3}/)*[0-9]{3})(?:\.p/([1-9][0-9]{0,2}))?', path)
    need(match, 'TLOG_TILES_PATH')
    index = int(re.sub('[x/]', '', match[1]))
    need(digits(index) == match[1] and index < 2**56 and int(match[2] or 1) < 256, 'TLOG_TILES_PATH')
    return index, int(match[2] or 256)


def merkle(hashes):
    """RFC 6962 Section 2.1 over a list of hashes."""
    if len(hashes) == 1:
        return hashes[0]
    k = 1 << ((len(hashes) - 1).bit_length() - 1)
    return join(merkle(hashes[:k]), merkle(hashes[k:]))


def width_at(size, level, index):
    return min(256, (size >> 8 * level) - 256 * index)


def required(size, start, end):
    """Partial tiles of the size, then full tiles from the top, then the bundles."""
    if start == end:
        return [], []
    partial = [(level, size >> 8 * level + 8) for level in reversed(range(8)) if (size >> 8 * level) % 256]
    bundles = list(range(start // 256, (end + 255) // 256))
    full = set()
    for index in bundles:
        level = 0
        while width_at(size, level, index) == 256:
            full.add((level, index))
            level, index = level + 1, index >> 8
    return partial + sorted(full, key=lambda item: (-item[0], item[1])), bundles


@functools.cache
def leaves(size, zero):
    zero = dict(zero)
    return [sha(b'\0' + record(zero, i)) for i in range(size)]


def record(zero, index):
    if index in zero:
        return bytes(zero[index])
    return (vector['recordPrefixAscii'] + str(index)).encode()


@functools.cache
def record_hash(size, zero, level, index):
    return merkle(leaves(size, zero)[index << 8 * level:index + 1 << 8 * level])


def root_from_tiles(size, files):
    """Joins the partial tile of every level, from the right."""
    result = None
    for level in range(8):
        width = (size >> 8 * level) % 256
        if not width:
            continue
        data = files[level, size >> 8 * level + 8]
        hashes = [data[32 * i:32 * i + 32] for i in range(width)]
        # Take the complete blocks from the right.
        while hashes:
            block = len(hashes) & -len(hashes)
            node = merkle(hashes[-block:])
            result = node if result is None else join(node, result)
            hashes = hashes[:-block]
    return result


def build(case, size, tiles, bundles):
    zero = tuple(sorted((int(k), v) for k, v in case.get('zeroEntries', {}).items()))
    files, known = {}, {}

    def entry(level, index):
        if case['tree'] == 'records':
            return record_hash(size, zero, level, index)
        if level == 0:
            return sha(b'\0' + record({}, index))
        return known.get((level, index)) or sha(f"{vector['sparsePrefixAscii']}{level}-{index}".encode())

    for level, index in sorted(tiles):
        width = width_at(size, level, index)
        hashes = [entry(level, 256 * index + i) for i in range(width)]
        files[level, index] = b''.join(hashes)
        if width == 256:
            known[level + 1, index] = merkle(hashes)
    for index in bundles:
        files['entries', index] = framed(record(dict(zero), 256 * index + i) for i in range(width_at(size, 0, index)))
    return files, zero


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


def change(files, tree_root, changes):
    files = dict(files)
    flip = lambda data, at: data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]
    for item in changes:
        path = item.get('file')
        data = files.get(path, b'')
        if 'flip' in item:
            files[path] = flip(data, item['flip'])
        elif 'drop' in item:
            del files[path]
        elif 'copy' in item:
            files[path] = files[item['copy']]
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
            files[full] = data + (framed(tail) if 'entries' in full else b''.join(sha(b'\0' + value) for value in tail))
            if not item.get('keep'):
                del files[path]
        else:
            tree_root = flip(tree_root, item['root'])
    return files, tree_root


def read(size, tree_root, start, end, tiles, bundles, supplied):
    need(size or tree_root == sha(b''), 'TLOG_TILES_ROOT')
    wanted = {}
    for folder, index in tiles + [('entries', index) for index in bundles]:
        width = width_at(size, 0 if folder == 'entries' else folder, index)
        wanted[name(folder, index, 256)] = wanted[name(folder, index, width)] = folder, index, width
    files = {}
    for path, data in supplied.items():
        need(path in wanted and wanted[path][:2] not in files, 'TLOG_TILES_UNREQUESTED', path)
        folder, index, width = wanted[path]
        count = width if '.p/' in path else 256
        if folder == 'entries':
            entries = split(data)
            need(entries is not None and len(entries) == count, MALFORMED, path)
            files[folder, index] = entries[:width]
        else:
            need(len(data) == 32 * count, 'TLOG_TILES_LENGTH', path)
            files[folder, index] = data[:32 * width]
    for folder, index, width in wanted.values():
        need((folder, index) in files, 'TLOG_TILES_MISSING', name(folder, index, width))
    if start == end:
        return []
    need(root_from_tiles(size, files) == tree_root, 'TLOG_TILES_ROOT')
    for level, index in tiles:
        if width_at(size, level, index) == 256:
            data, at = files[level, index], 32 * (index % 256)
            need(merkle([data[i:i + 32] for i in range(0, 8192, 32)]) == files[level + 1, index >> 8][at:at + 32], 'TLOG_TILES_ROOT', name(level, index, 256))
    result = []
    for index in bundles:
        path = name('entries', index, width_at(size, 0, index))
        for offset, entry in enumerate(files['entries', index]):
            at = 256 * index + offset
            need(sha(b'\0' + entry) == files[0, index][32 * offset:32 * offset + 32], MISMATCH, path, at)
            if start <= at < end:
                result.append(entry)
    return result


kinds = {}
for case in vector['cases']:
    outcome, result = ('VALID', None, None), None
    try:
        if case['kind'] == 'path':
            index, width = parse_path(case['path'])
            assert case['bundle'] == {'index': str(index), 'width': width}, case['id']
        else:
            size, start, end = (int(case[key]) for key in ('size', 'start', 'end'))
            need(0 <= start <= end <= size < 2**64, 'TLOG_TILES_RANGE')
            tiles, bundles = required(size, start, end)
            files, zero = build(case, size, tiles, bundles)
            named = {name(folder, index, width_at(size, 0 if folder == 'entries' else folder, index)): data for (folder, index), data in files.items()}
            order = [name(level, index, width_at(size, level, index)) for level, index in tiles] + [name('entries', index, width_at(size, 0, index)) for index in bundles]
            assert [{'path': path, 'sha256': sha(named[path]).hex()} for path in order] == case['required'], case['id']
            if case['tree'] == 'records':
                tree_root = merkle(leaves(size, zero)) if size else sha(b'')
            else:
                tree_root = root_from_tiles(size, files)
            assert tree_root.hex() == case['rootHex'], case['id']
            supplied, used_root = change({path: named[path] for path in order}, tree_root, case.get('changes', []))
            entries = read(size, used_root, start, end, tiles, bundles, supplied)
            assert entries == [record(dict(zero), i) for i in range(start, end)], case['id']
            result = {'count': len(entries), 'sha256': sha(framed(entries)).hex()}
    except Refused as error:
        outcome = error.args
    stored = case['expected'], case.get('errorPath'), int(case['errorIndex']) if 'errorIndex' in case else None
    assert outcome == stored, (case['id'], outcome, stored)
    assert result == case.get('result'), case['id']
    kinds[case['kind']] = kinds.get(case['kind'], 0) + 1
print('tlog-entries vectors verified', kinds)
