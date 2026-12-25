#!/usr/bin/env python3
"""Independently check vectors/tlog-removable-files.json and tlog-removable-files-paths.json.

The rule is computed from the numbers of full tiles of a tree, with an own reader of the
paths. For trees of up to 70,000 entries the files of the tree are also listed, and the rule
is compared with that list. Two wrong readers of paths must change the cases of the second file.
"""

import json
import random
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/tlog-removable-files.json').read_bytes())
other_forms = json.loads((root / 'vectors/tlog-removable-files-paths.json').read_bytes())
PATH = re.compile(r'tile/(entries|0|[1-9]|[1-5][0-9]|6[0-3])/((?:x[0-9]{3}/)*[0-9]{3})(?:\.p/([1-9][0-9]{0,2}))?')


def path_of(folder, index, width=256):
    digits = str(index)
    digits = digits.zfill(-(-len(digits) // 3) * 3)
    parts = [digits[at:at + 3] for at in range(0, len(digits), 3)]
    return f"tile/{folder}/{'/'.join(['x' + part for part in parts[:-1]] + parts[-1:])}" + ('' if width == 256 else f'.p/{width}')


def parse(path):
    """The folder, index and width of a file of the log, or None."""
    match = PATH.fullmatch(path)
    if not match:
        return None
    folder, digits, width = match.groups()
    index, width = int(re.sub('[x/]', '', digits)), int(width or 256)
    if index >= 1 << 56 or path_of(folder, index, width) != path:
        return None
    return folder, index, width


def removable(size, paths, parse=parse):
    if type(size) is not int or not 0 <= size < 1 << 64:
        return 'TLOG_TILES_RANGE', None
    if not isinstance(paths, list) or any(not isinstance(path, str) for path in paths):
        return 'TLOG_TILES_INPUT', None
    result = []
    for path in paths:
        file = parse(path)
        if file is None or path in result:
            continue
        folder, index, width = file
        full = size // 256 ** (1 if folder == 'entries' else int(folder) + 1)
        if width < 256 and index < full and (folder, index, 256) in map(parse, paths):
            result.append(path)
    return 'VALID', result


def files_of(size):
    """The paths of all files of a tree."""
    result, count, level = set(), size, 0
    while count:
        for index in range(-(-count // 256)):
            width = min(256, count - 256 * index)
            result |= {path_of(folder, index, width) for folder in ([level] if level else [0, 'entries'])}
        count, level = count // 256, level + 1
    return result


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 27
    for case in vector['cases']:
        expected, result = removable(int(case['size']), case['paths'])
        assert (expected, result) == (case['expected'], case.get('removable')), (case['id'], expected, result)

    # A reader that also takes other forms of a path, and one that takes the older form
    # tile/<height>/<level>/<index> as a file of the log.
    def loose(path):
        return parse(re.sub('/x000(?=/)', '', path.lstrip('/')))

    def older(path):
        return parse(path) or parse(re.sub('^tile/8/(?=[0-9]+/[0-9]{3}(\\.p/|$))', 'tile/', path))

    results = {name: [removable(int(case['size']), case['paths'], reader)[1] == case['removable'] for case in other_forms['cases']]
               for name, reader in (('own', parse), ('loose', loose), ('older', older))}
    assert results == {'own': [True, True, True], 'loose': [False, False, True], 'older': [True, True, False]}, results

    # A log that grows and keeps all files. After the removal by the size of a published
    # checkpoint, the files of this tree and of every larger one are there, or for an older
    # tree the full file in their place.
    source, total = random.Random(20261224), 0
    for _ in range(300):
        sizes = sorted({source.choice([source.randint(1, 1200), source.randint(65000, 66200)]) for _ in range(source.randint(2, 5))})
        present = set().union(*map(files_of, sizes))
        published = source.choice(sizes)
        code, gone = removable(published, sorted(present))
        assert code == 'VALID'
        total += len(gone)
        left = present - set(gone)
        for size in sizes:
            for path in files_of(size):
                assert path in left or size < published and path.partition('.p/')[0] in left, (published, size, path)
        # Nothing else can be removed: each partial file that is left has no full one in this tree.
        full = files_of(published)
        assert not [path for path in left if '.p/' in path and path.partition('.p/')[0] in full]
    print(f"tlog-removable-files vectors verified: {len(vector['cases'])} + {len(other_forms['cases'])} cases; 300 random logs, {total} files removed")
