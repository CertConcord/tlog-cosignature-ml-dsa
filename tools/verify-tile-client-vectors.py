#!/usr/bin/env python3
"""Independently check vectors/tile-client.json.

A model of the log gives the status and the decoded body of each request, and an own rule
of the reader gives the requests, the bytes or the error. The files, roots, proofs and
signatures are computed without the Node reference. Red controls change one rule each and
must change the listed cases.
"""

import hashlib
import importlib.util
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

root = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), root / f'tools/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tiles, removable, follow = (load(f'verify-{name}-vectors') for name in ('tlog-tiles', 'tlog-removable-files', 'checkpoint-follow'))
shared = follow.shared
vector = json.loads((root / 'vectors/tile-client.json').read_bytes())
tiles.vector = vector
tiles.record_range.cache_clear()
sha = lambda data: hashlib.sha256(data).hexdigest()
record = lambda index: (vector['recordPrefixAscii'] + str(index)).encode()


def content(path):
    """The authentic file at a path."""
    folder, index, width = removable.parse(path)
    if folder == 'entries':
        entries = [record(256 * index + i) for i in range(width)]
        return b''.join(len(entry).to_bytes(2, 'big') + entry for entry in entries)
    step = 256 ** int(folder)
    return b''.join(tiles.record_range((256 * index + i) * step, (256 * index + i + 1) * step) for i in range(width))


# Checkpoints, lines and the subtree signature.
RAW = {name: bytes.fromhex(key['spkiHex'])[len(shared.SPKI87):] for name, key in vector['keys'].items()}
assert all(bytes.fromhex(key['spkiHex']).startswith(shared.SPKI87) and key['algorithm'] == 'ml-dsa-87' for key in vector['keys'].values())
for checkpoint in vector['checkpoints'].values():
    assert tiles.record_range(0, int(checkpoint['size'])).hex() == checkpoint['rootHex']


def check_signature(key, start, end, node, time, signature):
    octets = lambda text: bytes([len(text)]) + text.encode()
    message = (b'subtree/v1\n\0' + octets(vector['keys'][key]['name']) + time.to_bytes(8, 'big') + octets(vector['origin'])
               + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + node)
    assert len(signature) == 4627
    shared.LIB['ml-dsa-87'].verify(RAW[key], message, signature)


for line in vector['lines'].values():
    dash, name, payload = line['text'].rstrip('\n').split(' ')
    payload, size = shared.strict_base64(payload), int(vector['checkpoints'][line['checkpoint']]['size'])
    assert dash == '\u2014' and name == vector['keys'][line['key']]['name'] and int.from_bytes(payload[4:12], 'big') == int(line['timestamp']) == vector['at']
    check_signature(line['key'], 0, size, tiles.record_range(0, size), vector['at'], payload[12:])
assert list(vector['signatures']) == ['w-a250-8-16'] and len(vector['lines']) == 3
for item in vector['signatures'].values():
    check_signature(item['key'], int(item['start']), int(item['end']), tiles.record_range(int(item['start']), int(item['end'])), 0, shared.strict_base64(item['base64']))


class Failed(Exception):
    def __init__(self, code, failed=None, status=None):
        self.outcome = {'expected': code, **({'failed': failed} if failed else {}), **({'status': status} if status else {})}


def response(reply):
    """(status, body, end) where end names what stops the exchange, if anything."""
    if reply is None:
        return 404, b'', None
    if reply.get('close') or reply.get('cut') or reply.get('brokenGzip'):
        return None, b'', 'NETWORK'
    if reply.get('abort') or reply.get('stall'):
        return None, b'', 'ABORTED'
    body = content(reply['file']) if 'file' in reply else bytes(reply.get('length', 0))
    if 'add' in reply:
        body = body[:reply['add']] if reply['add'] < 0 else body + bytes(reply['add'])
    if 'changed' in reply:
        at = 32 * reply['changed']
        body = body[:at] + bytes([body[at] ^ 1]) + body[at + 1:]
    return reply.get('status', 200), None if reply.get('endless') else body, None


class Reader:
    def __init__(self, reply, aborted=False, gone=(404, 410), cut=True, follow_length=False, exact=True, limit=65537, own_path=False):
        self.reply, self.aborted, self.requests = reply, aborted, []
        self.gone, self.cut, self.follow_length, self.exact, self.limit, self.own_path = gone, cut, follow_length, exact, limit, own_path

    def get(self, path, most, least):
        if self.aborted:
            raise Failed('TILE_READER_ABORTED', path)
        self.requests.append('GET ' + path)
        status, body, stop = response(self.reply(path))
        if stop:
            raise Failed('TILE_READER_' + stop, path)
        if status == 200 and (body is None or not least <= len(body) <= most):
            raise Failed('TILE_READER_LENGTH', path)
        return status, body

    def read(self, entries, path):
        file = removable.parse(path) if isinstance(path, str) else None
        if file is None or (file[0] == 'entries') != entries:
            raise Failed('TILE_READER_PATH')
        folder, index, width = file
        full = removable.path_of(folder, index)
        for served, count in dict.fromkeys([(path, width), (full, 256)]):
            most = (self.limit if entries else 32) * count
            try:
                status, body = self.get(served, most, 0 if entries or not self.exact else most)
            except Failed as error:
                if self.follow_length and served != full and error.outcome['expected'] == 'TILE_READER_LENGTH':
                    continue
                raise
            if status == 200:
                return (path if self.own_path else served), body if entries or not self.cut else body[:32 * width]
            if status not in self.gone or served == full:
                raise Failed('TILE_READER_STATUS', served, status)


def run_read(case, **rules):
    reader = Reader(case['replies'].get, case.get('abort', False), **rules)
    try:
        served, body = reader.read(case['function'] == 'readEntries', case['path'])
    except Failed as error:
        return {**error.outcome, 'requests': reader.requests}
    return {'expected': 'READ', **({'served': served} if case['function'] == 'readEntries' else {}), 'length': len(body), 'bytesSha256': sha(body), 'requests': reader.requests}


def run_settings(case):
    if case.get('noSignal') or not isinstance(case['prefix'], str):
        return {'expected': 'TILE_READER_SETTINGS'}
    url = urlsplit(case['prefix'])
    good = url.scheme in ('http', 'https') and url.netloc and '@' not in url.netloc and not re.search('[?#]', case['prefix'])
    return {'expected': 'CREATED' if good else 'TILE_READER_SETTINGS'}


# What each function reads, and what it gives if all files are authentic.
FOUND = {'compareCheckpoints': 'NEWER', 'collectWitnessLines': 'ADDED_QUORUM', 'collectSubtreeSignatures': 'SIGNED_QUORUM', 'checkWitnessState': 'BEHIND', 'compareWitnessViews': 'CONSISTENT'}
RANGE = {'collectSubtreeSignatures': (8, 16)}


def run_chain(case, **rules):
    present = list(dict.fromkeys(path for size in case['written'] for path in sorted(removable.files_of(size)) if path not in case.get('missing', [])))
    if case['removedBySize']:
        code, gone = removable.removable(case['removedBySize'], present)
        assert code == 'VALID' and gone or case.get('missing')
        present = [path for path in present if path not in gone]
    present = [path for path in present if path not in case.get('alsoRemoved', [])]
    changed = case.get('replace', {})
    reader = Reader(lambda path: {'file': path, **({'changed': changed['hash']} if path == changed.get('path') else {})} if path in present else None, **rules)
    name = case['function']
    size = case.get('size', 250)
    start, end = (case['index'], case['index'] + 1) if 'index' in case else (case['start'], case['end']) if 'start' in case else RANGE.get(name, (0, 200))
    wanted = tiles.needed(size, start, end)
    if name == 'entriesFromTiles':
        wanted = [item for item in wanted if item[2] < 256]
    held = {}
    try:
        for level, index, width in wanted:
            path = tiles.tile_path(level, index, width)
            _, held[level, index, width] = reader.read(False, path)
        for index in range(start // 256, (end - 1) // 256 + 1) if name == 'entriesFromTiles' else []:
            width = min(256, size - 256 * index)
            served, body = reader.read(True, removable.path_of('entries', index, width))
            entries = []
            while body:
                length = int.from_bytes(body[:2], 'big')
                entries.append(body[2:2 + length])
                body = body[2 + length:]
            if len(entries) != removable.parse(served)[2]:
                return {'expected': 'TLOG_TILES_ENTRIES', 'failed': served, 'requests': reader.requests}
            assert entries[:width] == [record(256 * index + i) for i in range(width)]
    except Failed as error:
        # compareCheckpoints reports the path that it asked for, with the error as its cause.
        return {'expected': 'CHECKPOINT_FOLLOW_TILE', 'failed': path, 'cause': error.outcome, 'requests': reader.requests}
    # Partial tiles are compared with the root first, then each full tile with its parent.
    if any(len(body) != 32 * width for (_, _, width), body in held.items()):
        level, index, width = next(file for file, body in held.items() if len(body) != 32 * file[2])
        return {'expected': 'TLOG_TILES_LENGTH', 'failed': tiles.tile_path(level, index, width), 'requests': reader.requests}
    for file, body in held.items():
        if body != content(tiles.tile_path(*file)):
            return {'expected': 'TLOG_TILES_ROOT', **({'failed': tiles.tile_path(*file)} if file[2] == 256 else {}), 'requests': reader.requests}
    if name == 'entriesFromTiles':
        found = f'{record(start).decode()} {end - start}'
    elif name == 'inclusionProofFromTiles':
        found = sha(b''.join(tiles.record_range(lo, hi) for lo, hi in tiles.subtree_ranges(0, size, start, end)))
    else:
        found = FOUND[name]
    return {'expected': 'ACCEPTED', 'result': found, 'requests': reader.requests}


DERIVED = ('expected', 'served', 'length', 'bytesSha256', 'requests', 'failed', 'status', 'cause', 'result')


def differing(**rules):
    changed = set()
    for case in vector['cases']:
        outcome = run_settings(case) if case['kind'] == 'settings' else (run_read if case['kind'] == 'read' else run_chain)(case, **rules)
        if outcome != {name: case[name] for name in DERIVED if name in case}:
            changed.add(case['id'].removeprefix('tile-client-'))
            if not rules:
                print(case['id'], outcome)
    return changed


if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 109
    assert differing() == set()
    controls = [
        (dict(gone=()), {'partial-tile-status-404', 'partial-entries-status-410', 'compare-checkpoints', 'entries-from-tiles'}),
        (dict(gone=(404,)), {'partial-tile-status-410', 'partial-entries-status-410'}),
        (dict(gone=(403, 404, 410)), {'partial-tile-status-403', 'partial-entries-status-403'}),
        (dict(gone=(404, 410, 500)), {'partial-tile-status-500', 'partial-entries-status-500'}),
        (dict(gone=(302, 404, 410)), {'partial-tile-status-302', 'partial-entries-status-302'}),
        (dict(cut=False), {'partial-tile-status-404', 'compare-checkpoints', 'hash-after-the-width-is-changed'}),
        (dict(follow_length=True), {'partial-tile-one-octet-less', 'partial-tile-has-the-full-content', 'entries-over-the-limit'}),
        (dict(exact=False), {'partial-tile-one-octet-less', 'full-tile-one-octet-less'}),
        (dict(limit=65536), {'entries-at-the-limit', 'full-entries-at-the-limit-with-gzip'}),
        (dict(limit=65538), {'entries-over-the-limit', 'full-entries-over-the-limit-with-gzip'}),
        (dict(own_path=True), {'partial-entries-status-404', 'partial-entries-status-410'}),
    ]
    for rules, expected in controls:
        assert expected <= differing(**rules), (rules, expected - differing(**rules))
    print(f"tile-client vectors verified: {len(vector['cases'])} cases, {len(controls)} red controls")
