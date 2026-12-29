#!/usr/bin/env python3
"""Independently check vectors/tlog-commit.json.

A model of the append, written from section 9 of the draft, runs the steps of each case and
gives the answers and the changes of the store. Its states hold the entries themselves, and
every root and file is computed from them. The checkpoints are read and their signatures
verified with tools/verify-checkpoint-follow-vectors.py. For each case and for random orders
with faults and stops, each path must have one content, each signed tree must be readable
from the files, all signed trees must be consistent, the errors must say correctly whether
the entries are in the log, and a later append must succeed. Models with one rule left out
must break this.
"""

import functools
import importlib.util
import itertools
import json
import random
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared, sha, join = follow.shared, follow.sha, follow.join
vector = json.loads((root / 'vectors/tlog-commit.json').read_bytes())
origin, prefix = vector['origin'], vector['recordPrefixAscii']
NOT, YES, UNKNOWN = 'NOT_COMMITTED', 'COMMITTED', 'UNKNOWN'
leaf = functools.lru_cache(None)(lambda entry: sha(b'\0' + entry))


@functools.lru_cache(200000)
def merkle(hashes):
    if len(hashes) < 2:
        return hashes[0] if hashes else follow.EMPTY
    k = 1 << (len(hashes) - 1).bit_length() - 1
    return join(merkle(hashes[:k]), merkle(hashes[k:]))


def path_of(folder, index, width):
    assert index < 1000
    return f'tile/{folder}/{index:03}' + ('' if width == 256 else f'.p/{width}')


@functools.lru_cache(20000)
def tree(entries):
    """The root and the files of a tree: the bundles, then the tiles from level 0 up."""
    files, hashes = {}, [leaf(entry) for entry in entries]
    parts = lambda items: [items[i:i + 256] for i in range(0, len(items), 256)]
    for index, part in enumerate(parts(entries)):
        files[path_of('entries', index, len(part))] = b''.join(len(entry).to_bytes(2, 'big') + entry for entry in part)
    result = merkle(tuple(hashes))
    for level in range(8):
        for index, part in enumerate(parts(hashes)):
            files[path_of(level, index, len(part))] = b''.join(part)
        hashes = [merkle(tuple(part)) for part in parts(hashes) if len(part) == 256]
    return result, files


def partial(entries):
    """The files that an append continues: the partial tiles from the top level down, then the bundle."""
    names = [path for path in tree(entries)[1] if '.p/' in path]
    tiles = [path for path in names if 'entries' not in path]
    return sorted(tiles, reverse=True) + [path for path in names if 'entries' in path]


# The checkpoints. The key ID is the one of a log line, which section 4 gives.
raw = bytes.fromhex(vector['key']['spkiHex'])
start, kind = follow.SPKI['ml-dsa-87']
assert raw.startswith(bytes.fromhex(start)) and len(raw) == len(start) // 2 + 2592
raw = raw[len(start) // 2:]
KEY = origin, sha(origin.encode() + b'\n' + kind + raw)[:4], 'ml-dsa-87', raw
checkpoints = {}
for name, item in vector['checkpoints'].items():
    body, _, line = item['text'].partition('\n\n')
    first, size, node = body.split('\n')
    owner, identifier, payload = follow.split_line(line)
    assert (first, size, shared.strict_base64(node).hex(), owner, identifier) == (origin, item['size'], item['rootHex'], *KEY[:2]), name
    assert payload[:8] == int(item['timestamp']).to_bytes(8, 'big'), name
    assert follow.signs(KEY, {'origin': origin, 'size': int(size), 'root': bytes.fromhex(item['rootHex'])}, payload), name
    checkpoints[int(size), item['rootHex'], int(item['timestamp'])] = name


class Fault(Exception):
    """A method that failed."""


class Refused(Exception):
    pass


def refuse(code, entries, size=None, path=None, index=None):
    raise Refused({'code': code, 'entries': entries, **({'size': str(size)} if size is not None else {}),
                   **({'path': path} if path else {}), **({'index': str(index)} if index is not None else {})})


def append(run, name, added, attempts, rule=None):
    """The steps of `commitAppend`. Each yield is one operation, and gives its result."""

    def read(entries, size=None):
        try:
            state = yield 'read',
        except Fault:
            refuse('TLOG_COMMIT_READ', entries, size)
        return state

    def write(files, old, entries, size=None):
        for path, data in files.items():
            try:
                done = yield 'writeFile', path, data
            except Fault:
                done = None
            if done is not True:
                refuse('TLOG_COMMIT_FILE', entries, size, path)
        try:
            yield 'replace', old, (old, {})
        except Fault:
            pass

    committed, new_files = NOT, {}
    # A call that repeats another one (section 9). `run.repeats` has the state that it started from.
    open_, first = name in run.repeats, run.repeats.get(name)
    if open_:
        run.started[name] = first
    NOT_YET = UNKNOWN if open_ and rule != 'an open question is a no' else NOT
    while True:
        if attempts == 0:
            refuse('TLOG_COMMIT_BUSY', NOT_YET)
        attempts -= 1
        state = yield from read(NOT_YET)
        old, files = state or ((), {})
        if files and rule != 'earlier files are left':
            yield from write(files, old, NOT_YET)
        # A file of a smaller size can have been removed after `old` was read.
        def missing(error):
            if error.args[0]['code'] != 'TLOG_TILES_MISSING' and rule != 'every fault of a file is repeated' or rule == 'the state is not read after a missing file':
                raise error
            run.missed.add(name)
            latest = yield from read(NOT_YET)
            run.missed.discard(name)
            now = latest[0] if latest else ()
            if len(now) > len(old):
                return
            if tree(now)[0] != tree(old)[0]:
                refuse('TLOG_COMMIT_READ', NOT_YET)
            raise error

        if open_ and (state and old) != first:
            start = len(first or ())
            if state is None or start and len(old) <= start or old[:start] != (first or ()):
                refuse('TLOG_COMMIT_READ', UNKNOWN)
            if len(old) >= start + len(added):
                try:
                    yield from run.read_all(old, start, start + len(added))
                except Refused as error:
                    yield from missing(error)
                    continue
            open_, NOT_YET = False, NOT
            compared = 1 if rule == 'only the first entry is compared' else len(added)
            if old[start:start + compared] == added[:compared] and len(old) >= start + len(added):
                committed, mine, new_files = YES, old[:start + len(added)], {}
                break
        given = {}
        for path in partial(old):
            try:
                given[path] = yield 'readFile', path
            except Fault:
                refuse('TLOG_COMMIT_READ', NOT_YET, None, path)
        try:
            check(old, given, NOT_YET)
        except Refused as error:
            yield from missing(error)
            continue
        if not added:
            mine = old
            break
        mine = old + added
        if name in run.records and not (rule == 'only the first state is recorded' and run.records[name] in run.kept) and rule != 'the state is recorded after the write':
            try:
                recorded = yield 'record', state and old
            except Fault:
                recorded = None
            if recorded is not True and rule != 'a failed record is ignored':
                refuse('TLOG_COMMIT_RECORD', NOT_YET)
        run.started[name] = state and old
        new_files = {path: data for path, data in tree(mine)[1].items() if path not in tree(old)[1]}
        if rule == 'files before the state':
            for path, data in new_files.items():
                try:
                    yield 'writeFile', path, data
                except Fault:
                    refuse('TLOG_COMMIT_FILE', NOT, None, path)
        try:
            done = yield 'replace', state and old, (mine, {} if rule in ('files before the state', 'state without the files') else new_files)
        except Fault:
            done = None
        if name in run.records and rule == 'the state is recorded after the write':
            try:
                yield 'record', state and old
            except Fault:
                pass
        if done is None:
            if rule == 'an unknown result is repeated':
                continue
            refuse('TLOG_COMMIT_STORE', UNKNOWN)
        if done or rule == 'false is success':
            committed = YES
            break
    size = len(mine) if committed == YES else None
    if new_files and rule not in ('files before the state', 'signature before the files'):
        yield from write(new_files, mine, YES, size)
    latest = yield from read(committed, size)
    now = latest[0] if latest else ()
    answer = {'size': str(len(mine)), 'rootHex': tree(mine)[0].hex()}
    if len(now) > len(mine):
        return {**answer, 'checkpoint': None, 'published': False}
    if tree(now)[0] != tree(mine)[0] and rule is None:
        refuse('TLOG_COMMIT_READ', committed, size)
    time = run.now
    if time <= 0:
        refuse('TLOG_COMMIT_CLOCK', committed, size)
    checkpoint = yield from run.sign_checkpoint(name, mine, time, committed, size)
    if rule == 'signature before the files':
        yield from write(new_files, mine, YES, size)
    if rule != 'the state is not read after the signature':
        try:
            latest = run.between[name] if rule == 'the state is read after the first signature only' else (yield from read(committed, size))
        except Refused:
            if rule != 'a failed read releases the checkpoint':
                raise
            latest = mine, {}
        now = latest[0] if latest else ()
        if len(now) > len(mine):
            return {**answer, 'checkpoint': None, 'published': False}
        if tree(now)[0] != tree(mine)[0] and rule is None:
            refuse('TLOG_COMMIT_READ', committed, size)
    try:
        published = yield 'publish', mine, time
    except Fault:
        published = None
    if published is None:
        refuse('TLOG_COMMIT_PUBLISH', committed, size)
    return {**answer, 'checkpoint': checkpoint, 'published': published}


def bundle_entries(data, width):
    parts, offset = [], 0
    for _ in range(width):
        if offset + 2 > len(data):
            return None
        end = offset + 2 + int.from_bytes(data[offset:offset + 2], 'big')
        parts.append(data[offset + 2:end])
        offset = end
    return parts if offset == len(data) else None


def check(entries, given, said=NOT, size=None, *, repeated=None, rule=None):
    """Read the old files or check the range of a repeated append."""
    expected = tree(entries)[1]
    bundles = {}
    for path, data in given.items():
        width = int(path.partition('.p/')[2] or 256)
        if data is not None and 'entries' in path:
            parts = bundle_entries(data, width)
            if parts is None:
                refuse('TLOG_TILES_ENTRIES', said, size, path)
            bundles[path] = parts
        elif data is not None and len(data) != 32 * width:
            refuse('TLOG_TILES_LENGTH', said, size, path)
    # If several files are missing, a tile is named before a bundle.
    for path, data in sorted(given.items(), key=lambda item: 'entries' in item[0]):
        if data is None:
            refuse('TLOG_TILES_MISSING', said, size, path)
    # A partial tile is checked against the root only, so the fault names no path.
    for full in (False, True):
        for path in given:
            if 'entries' not in path and ('.p/' not in path) is full and given[path] != expected[path]:
                refuse('TLOG_TILES_ROOT', said, size, path if full else None)
    for path, parts in bundles.items():
        first = 256 * int(path.split('/')[2].split('.')[0])
        bounded = repeated is not None and (len(parts) == 256 or rule == 'partial bundles are also sliced')
        for index, entry in enumerate(parts, first):
            if bounded and rule != 'full bundles are checked whole' and not repeated[0] <= index < repeated[1]:
                continue
            if leaf(entry) != leaf(entries[index]):
                refuse('TLOG_TILES_ENTRY_HASH', said, size, path, index if repeated is not None else None)


# States that do not continue the one that was read. Their content has no other meaning.
SMALLER_STATES = {'no-state': lambda state: None, 'smaller': lambda state: (state[0][:-1], {}), 'other-root': lambda state: (state[0][:-1] + (b'?',), {})}
WRONG_STATES = {'short-root', 'number-size', 'zero-size-other-root', 'no-files', 'bad-path'}


class Run:
    """The store of one case and all its calls. A state is the entries and the files to write."""

    def __init__(self, initial, calls, at, rule=None):
        self.now, self.rule = at, rule
        self.state = None if initial is None else (initial, {})
        self.files, self.published, self.events = dict(tree(initial or ())[1]), None, []
        self.contents, self.signed, self.found = {path: {data} for path, data in self.files.items()}, [], set()
        self.calls, self.answers, self.pending = calls, {}, {}
        self.repeats, self.started, self.late = {}, {}, {}
        # `records` has the name under which a call keeps its state, and `kept` the last states.
        self.records, self.kept = {}, {}
        self.running = {}
        # Whether a case names the read after the last signature as a step, and the state at the
        # first signature of each call.
        self.reads_after, self.between = False, {}
        # The same for the read after a missing file, and the calls that are at this read.
        self.reads_missing, self.missed = False, set()
        for name, (added, attempts) in calls.items():
            self.start(name, added, attempts)

    def start(self, name, added, attempts=4):
        self.calls[name] = added, attempts
        self.running[name] = append(self, name, added, attempts, self.rule)
        self.go(name, lambda call: next(call))

    def go(self, name, action):
        self.pending.pop(name, None)
        try:
            self.pending[name] = action(self.running[name])
        except StopIteration as end:
            self.answers[name] = end.value
        except Refused as error:
            self.answers[name] = error.args[0]

    def play(self, step):
        """One step of a case, in the words of the vector."""
        name, *rest = step.split(' ')
        if rest[0] == 'finish':
            return self.finish(name)
        kind = {'readFiles': 'readFile', 'writeFiles': 'writeFile'}.get(rest[0], rest[0])
        assert self.pending[name][0] == kind, (step, self.pending[name][0])
        self.step(name, *rest[1:])
        if kind in ('sign', 'signPrevious') and not self.reads_after and self.pending.get(name, ' ')[0] == 'read':
            self.step(name)
        while kind != rest[0] and name in self.pending and self.pending[name][0] == kind:
            self.step(name)
        if name in self.missed and not self.reads_missing:
            self.step(name)

    def step(self, name, fault=None):
        kind, *values = self.pending[name]
        try:
            result = getattr(self, kind)(name, fault, *values)
        except Fault as error:
            return self.go(name, lambda call: call.throw(error))
        self.go(name, lambda call: call.send(result))

    def finish(self, name):
        while name in self.pending:
            self.step(name)

    def read(self, name, fault):
        if fault:
            if fault in SMALLER_STATES:
                return SMALLER_STATES[fault](self.state)
            assert fault in WRONG_STATES | {'throw', 'no-value'}
            raise Fault
        return self.state

    def readFile(self, name, fault, path):
        if fault == 'throw':
            raise Fault
        return None if fault == 'missing' else self.files.get(path.partition('.p/')[0] if fault == 'full' else path)

    def read_all(self, entries, start, end):
        """Reads the entries from `start` to `end` and checks them against the root of `entries`."""
        paths = [path_of('entries', index, min(256, len(entries) - 256 * index)) for index in range(start // 256, (end - 1) // 256 + 1)]
        yield from self.read_paths(entries, paths + [path for path in tree(entries)[1] if 'entries' not in path], UNKNOWN,
                                   repeated=(start, end))

    def read_paths(self, entries, paths, said, size=None, *, repeated=None):
        given = {}
        for path in paths:
            try:
                given[path] = yield 'readFile', path
            except Fault:
                refuse('TLOG_COMMIT_READ', said, size, path)
        check(entries, given, said, size, repeated=repeated, rule=self.rule)

    def change(self, fault, action, name=None):
        """A write of the store. None is a value other than true or false."""
        if fault == 'throw':
            raise Fault
        if fault in ('false', 'no-value'):
            return False if fault == 'false' else None
        if fault == 'late':
            self.late[name] = action
            raise Fault
        result = action()
        if fault == 'write-then-throw':
            raise Fault
        return None if fault == 'write-then-one' else result

    def replace(self, name, fault, previous, state):
        def action():
            stored = self.state and tree(self.state[0])[0]
            if stored != (None if previous is None else tree(previous)[0]) or bool(self.state) != (previous is not None):
                return False
            self.state = state
            self.events.append(f'{name} replace {len(state[0])} {tree(state[0])[0].hex()} {len(state[1])}')
            return True
        return self.change(fault, action, name)

    def record(self, name, fault, previous):
        def action():
            self.kept[self.records[name]] = previous
            self.events.append(f'{name} record ' + ('none' if previous is None else f'{len(previous)} {tree(previous)[0].hex()}'))
            return True
        return self.change(fault, action)

    def writeFile(self, name, fault, path, data):
        def action():
            self.files[path] = data
            self.contents.setdefault(path, set()).add(data)
            self.events.append(f'{name} write {path} {sha(data).hex()}')
            return True
        return self.change(fault, action)

    def sign_checkpoint(self, name, entries, time, committed, size):
        """The signature step of a call. It gives the name of the checkpoint."""
        try:
            good = yield 'sign', entries, time
        except Fault:
            refuse('TLOG_COMMIT_SIGNER', committed, size)
        if not good:
            refuse('TLOG_COMMIT_SIGNATURE', committed, size)
        return checkpoints.get((len(entries), tree(entries)[0].hex(), time))

    def sign(self, name, fault, entries, time):
        if fault == 'throw':
            raise Fault
        node = tree(entries)[0].hex()
        self.events.append(f'{name} sign {checkpoints.get((len(entries), node, time))}')
        self.signed.append(entries)
        if any(self.files.get(path) != data for path, data in tree(entries)[1].items() if path in needed(entries)):
            self.found.add('unreadable')
        return fault is None

    def publish(self, name, fault, entries, time):
        def action():
            if self.published and (self.published[0] > len(entries) or self.published[1] > time):
                return False
            self.published = len(entries), time
            self.events.append(f'{name} publish {len(entries)} {time}')
            return True
        return self.change(fault, action)

    def broken(self):
        """The parts of the property that this run breaks."""
        found = set(self.found)
        if any(len(data) > 1 for data in self.contents.values()):
            found.add('content')
        if any(self.files.get(path) != tree(entries)[1][path] for entries in self.signed for path in needed(entries)):
            found.add('unreadable')
        for first, second in itertools.combinations(sorted(set(self.signed), key=len), 2):
            if second[:len(first)] != first:
                found.add('fork')
        log = self.state[0] if self.state else ()
        for name, (added, _) in self.calls.items():
            answer = self.answers.get(name)
            if added:
                count = log.count(added[0])
                said = answer.get('entries', YES) if answer else UNKNOWN
                if count not in {YES: (1,), NOT: (0,), UNKNOWN: (0, 1)}[said]:
                    found.add('count')
        return found


def needed(entries):
    """All files of a tree are read: the partial ones of its size and every full one."""
    return tree(entries)[1]


def text(answer):
    if answer is None:
        return 'STOPPED'
    if 'code' in answer:
        return '_'.join([answer['code'], answer['entries'], *([answer['size']] if 'size' in answer else [])])
    return ('PUBLISHED' if answer['published'] else 'SIGNED' if answer['checkpoint'] else 'UNSIGNED') + '_' + answer['size']


numbered = lambda name, count: tuple(f'{prefix}{name}-{i}'.encode() for i in range(count))

if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 76
    for case in vector['cases']:
        initial = None if case['initial'] is None else numbered('old', case['initial'])
        run = Run(initial, {}, vector['at'])
        for path in case.get('damagedFiles', []):
            run.files[path] = bytes([run.files[path][0] ^ 1]) + run.files[path][1:]
        for name, call in case['calls'].items():
            run.start(name, numbered(call.get('as', name), call['count']), call.get('attempts', 4))
        for step in case['steps']:
            name, *rest = step.split(' ')
            if name == 'time':
                run.now = int(rest[0])
            elif name == 'outside':
                run.state = numbered('other', case['initial']), {}
            else:
                run.play(step)
        answers = {name: run.answers.get(name) for name in case['calls']}
        assert answers == case['answers'], (case['id'], answers, case['answers'])
        assert run.events == case['events'], (case['id'], run.events)
        assert case['expected'] == '_AND_'.join(map(text, answers.values())), case['id']
        # Repeating the entries of an unknown result adds them twice, which one case shows.
        allowed = {'count'} if case['id'].endswith('then-the-same-entries') else set()
        if 'outside' not in case['steps'] and not case.get('damagedFiles'):
            assert run.broken() == allowed, (case['id'], run.broken())

    def random_run(source, rule):
        """Up to four calls in a random order, with faults and stops, and then one without a fault."""
        size = source.choice([None, 1, 254, 255, 300])
        calls = {name: (numbered(name, source.randint(0, 3)), source.randint(1, 4)) for name in 'abcd'[:source.randint(2, 4)]}
        run = Run(None if size is None else numbered('old', size), calls, 1000, rule)
        faults = {'read': ['throw'], 'readFile': ['throw', 'missing'], 'replace': ['throw', 'write-then-throw', 'false', 'no-value'],
                  'writeFile': ['throw', 'write-then-throw', 'false'], 'sign': ['throw', 'changed'], 'publish': ['throw', 'write-then-throw']}
        while run.pending:
            run.now += source.random() < 0.3
            name = source.choice(list(run.pending))
            if source.random() < 0.03:
                del run.pending[name]
                continue
            kind = run.pending[name][0]
            run.step(name, source.choice(faults[kind]) if source.random() < 0.08 else None)
        run.now += 1
        run.start('last', numbered('last', 1))
        run.finish('last')
        if not run.answers['last'].get('published'):
            run.found.add('stuck')
        return run

    RUNS = 5000
    rules = {'files before the state': {'content', 'unreadable'}, 'state without the files': {'stuck'}, 'earlier files are left': {'stuck'},
             'signature before the files': {'unreadable'}, 'false is success': {'count'}, 'an unknown result is repeated': {'count'}}
    broken = {}
    for rule in (None, *rules):
        source, broken[rule], signed = random.Random(20261224), {}, 0
        for _ in range(RUNS if rule is None else 1000):
            run = random_run(source, rule)
            signed += len(run.signed)
            for kind in run.broken():
                broken[rule][kind] = broken[rule].get(kind, 0) + 1
        assert signed > 1000, (rule, signed)
    assert broken[None] == {}, broken[None]
    for rule, kinds in rules.items():
        assert kinds <= broken[rule].keys(), (rule, broken[rule])
    print(f"tlog-commit vectors verified: {len(vector['cases'])} cases, {len(checkpoints)} checkpoints; {RUNS} random orders keep the property;",
          '; '.join(f'{rule}: {broken[rule]}' for rule in rules))
