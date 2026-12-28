#!/usr/bin/env python3
"""Independently check vectors/tlog-files.json.

The good files are made here from the entries. The expected report follows from these files, the
list of faults and the rule of draft section 9 for one fault, for two faults and for lost
folders. Hashes of damaged files are not used. For more faults the properties are checked: a
wrong file differs from the good one, and the given bytes are those of the good one.
"""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/tlog-files.json').read_bytes())
manifest = json.loads((root / 'vectors/manifest.json').read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha((root / 'vectors/tlog-files.json').read_bytes()) == manifest['sha256']['vectors/tlog-files.json']
node = lambda left, right: hashlib.sha256(b'\1' + left + right).digest()


def path_of(folder, index, width):
    digits = str(index)
    digits = digits.zfill(-(-len(digits) // 3) * 3)
    parts = [digits[at:at + 3] for at in range(0, len(digits), 3)]
    return f"tile/{folder}/{'/'.join(['x' + part for part in parts[:-1]] + parts[-1:])}" + ('' if width == 256 else f'.p/{width}')


def tree_hash(hashes):
    """RFC 9162 section 2.1.1, from leaf hashes."""
    if not hashes:
        return hashlib.sha256(b'').digest()
    if len(hashes) == 1:
        return hashes[0]
    k = 1
    while 2 * k < len(hashes):
        k *= 2
    return node(tree_hash(hashes[:k]), tree_hash(hashes[k:]))


logs = {}


def log(size):
    """The root and the good files in the order of the report: from the top, each before those below it."""
    if size in logs:
        return logs[size]
    entries = [f"{vector['entryPrefixAscii']}{i}".encode() for i in range(size)]
    levels = [[hashlib.sha256(b'\0' + entry).digest() for entry in entries]]
    while len(levels[-1]) >= 256:
        last = levels[-1]
        levels.append([tree_hash(last[at:at + 256]) for at in range(0, len(last) // 256 * 256, 256)])
    files = []

    def add(level, index):
        part = levels[level][256 * index:256 * index + 256]
        span = 256 ** level
        cover = (256 * index * span, (256 * index + len(part)) * span)
        files.append((path_of(level, index, len(part)), b''.join(part), cover, level))
        if level == 0:
            data = b''.join(len(entry).to_bytes(2, 'big') + entry for entry in entries[256 * index:256 * index + 256])
            files.append((path_of('entries', index, len(part)), data, cover, None))
        else:
            for child in range(256 * index, 256 * index + len(part)):
                add(level - 1, child)

    for level in range(len(levels) - 1, -1, -1):
        if len(levels[level]) % 256:
            add(level, len(levels[level]) // 256)
    logs[size] = (tree_hash(levels[0]), files)
    return logs[size]


def status_of(change, is_bundle):
    """The status of a changed file if nothing about it is proven."""
    if change == 'missing':
        return 'MISSING'
    # The entries of a bundle have to fill it exactly, and a tile has 32 bytes for each hash.
    return 'WRONG' if change in ('one-byte-short', 'one-byte-long') else None


def expected_report(size, faults):
    """The report for at most two damaged files, or for folders that are lost or damaged."""
    _, files = log(size)
    changed = {}
    for fault in faults:
        for path, *_ in files:
            if path == fault['path'] or fault['path'].endswith('/') and path.startswith(fault['path']):
                changed[path] = fault['change']
    own_bundle = lambda path: path.replace('tile/0/', 'tile/entries/')
    lost = [path for path, _, _, level in files if level == 0 and path in changed and own_bundle(path) in changed]
    all_open = any('.p/' in path for path in lost)
    report = []
    for path, data, (start, end), level in files:
        change = changed.get(path)
        unproven = all_open or path in lost or level is None and path.replace('entries', '0') in lost
        if change is None:
            if all_open:
                report.append((path, 'UNDETERMINED', start, end, None))
            continue
        status = status_of(change, level is None)
        if status is None:
            # The tile above a full level 0 tile is right, so the stored hash shows the fault.
            status = 'UNDETERMINED' if unproven and (all_open or level is None) else 'WRONG'
        report.append((path, status, start, end, None if unproven or level is None else sha(data)))
    return report


kinds = {'one': 0, 'two': 0, 'folders': 0, 'more': 0, 'root': 0}
for case in vector['cases']:
    size, faults = case['size'], case['faults']
    good_root, files = log(size)
    if 'rootHex' in case and bytes.fromhex(case['rootHex']) != good_root:
        kinds['root'] += 1
        if size == 0:
            assert case['expected'] == 'TLOG_FILES_TREE' and 'files' not in case, case['id']
            continue
        # The files are those of another tree, so the root proves none of them.
        report = [(path, 'UNDETERMINED', start, end, None) for path, _, (start, end), _ in files]
    elif all(fault['path'].endswith('/') for fault in faults) or len(faults) <= 2:
        kinds['folders' if faults and faults[0]['path'].endswith('/') else 'one' if len(faults) < 2 else 'two'] += 1
        report = expected_report(size, faults)
    else:
        kinds['more'] += 1
        report = None
    if report is None:
        by_path = {path: (sha(data), cover) for path, data, cover, _ in files}
        damaged = {fault['path']: fault['change'] for fault in faults}
        found = {item['path']: item for item in case['findings']}
        assert len(found) == len(case['findings']) and set(damaged) <= set(found), case['id']
        # The order of the report is that of the files.
        assert list(found) == [path for path in by_path if path in found], case['id']
        for path, item in found.items():
            good, cover = by_path[path]
            assert item['bytesSha256'] in (None, good) and (int(item['start']), int(item['end'])) == cover, case['id']
            assert item['status'] in ('MISSING', 'WRONG', 'UNDETERMINED'), case['id']
            assert item['status'] == 'UNDETERMINED' or path in damaged, case['id']
            assert (item['status'] == 'MISSING') == (damaged.get(path) == 'missing'), case['id']
        numbers = tuple(sum(item['status'] == status for item in found.values()) for status in ('MISSING', 'WRONG', 'UNDETERMINED'))
        assert case['expected'] == 'FAULTY' and (case['files'], case['missing'], case['wrong'], case['undetermined']) == (len(files), *numbers), case['id']
        assert case['missing'] == sum(change == 'missing' for change in damaged.values()), case['id']
        continue
    count = lambda status: sum(item[1] == status for item in report)
    assert case['expected'] == ('FAULTY' if report else 'GOOD'), case['id']
    assert (case['files'], case['missing'], case['wrong'], case['undetermined']) == (len(files), count('MISSING'), count('WRONG'), count('UNDETERMINED')), case['id']
    if 'findings' in case:
        given = [(item['path'], item['status'], int(item['start']), int(item['end']), item['bytesSha256']) for item in case['findings']]
        assert given == report, case['id']
    else:
        lines = ''.join(' '.join('' if value is None else str(value) for value in item) + '\n' for item in report)
        assert sha(lines.encode()) == case['findingsSha256'], case['id']
assert all(kinds.values()), kinds
print(f"tlog-files vectors: {len(vector['cases'])} cases, {kinds}")
