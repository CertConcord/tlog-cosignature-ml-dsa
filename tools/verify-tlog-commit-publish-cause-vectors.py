#!/usr/bin/env python3
"""Independently check vectors/tlog-commit-publish-cause.json.

Rebuilds the trees from their entries and derives with an own model what each call returns or
which error it has, which members that error has, and what is stored and published at the end.
The tree and tile rules are those of tools/verify-checkpoint-follow-vectors.py. Each red
control changes one rule and must change exactly the named cases.

Two limits: `published.lines` is not used, because each published checkpoint has one line of its
own name, and a repeated call counts its entries as found if the size has grown.
"""

import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared, sha = follow.shared, follow.sha
raw = (root / 'vectors/tlog-commit-publish-cause.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector = json.loads(raw)
follow.vector = vector  # The prefix of the entries.
checkpoints, lines = vector['checkpoints'], vector['lines']
own = lambda size: {'kind': 'records', 'size': str(size)}
root_of = lambda tree: follow.range_hash(tree, 0, int(tree['size']))
described = lambda size: {'size': str(size), 'rootHex': root_of(own(size)).hex()}


def note_of(checkpoint):
    item = checkpoints[checkpoint]
    return f"{item['origin']}\n{item['size']}\n{shared.base64.b64encode(bytes.fromhex(item['rootHex'])).decode()}\n\n{lines[checkpoint]['text']}"


def last_file(kind, size):
    """The path of the last tile or entry bundle of a small tree whose last tile is partial."""
    assert 0 < size < 256
    return kind + follow.tile_path(0, 0, size).removeprefix('tile/0/')


class Publisher:
    """publishCheckpoint with one policy that lists the key of the log."""

    def __init__(self, case, drop):
        self.how, self.drop, self.name = case['publish'].get('checkpoint'), drop, None
        self.damaged = False
        if case['published']:
            self.name, self.damaged = case['published']['checkpoint'], case['published'].get('damaged', False)

    def text(self):
        return None if self.name is None else note_of(self.name)[:-1] if self.damaged else note_of(self.name)

    def __call__(self, new):
        """True, False or the members of the error."""
        how, tile = self.how, self.how.get('tile', {})
        if how.get('clockFails'):
            return {'code': 'TLOG_PUBLISH_CLOCK'}
        if how.get('readFails'):
            return {'code': 'TLOG_PUBLISH_READ'}
        if self.name:
            old, target = checkpoints[self.name], checkpoints[new]
            old_size, size = int(old['size']), int(target['size'])
            # A checkpoint of another log has no line of a key with the name of that log.
            if self.damaged or old['origin'] != vector['origin']:
                return {'code': 'TLOG_PUBLISH_STORED'}
            if size < old_size:
                return False
            if size == old_size and old['rootHex'] != target['rootHex']:
                return {'code': 'TLOG_PUBLISH_ROOT'}
            if size > old_size and not how.get('withoutTiles'):
                wanted = follow.tiles_for(size, old_size)
                if tile:
                    (kind, path), = tile.items()
                    assert path in wanted
                    fault = {'fails': {}, 'absent': {'fault': 'TLOG_TILES_LENGTH'}, 'flip': {'fault': 'TLOG_TILES_ROOT'}}[kind]
                    named = {} if kind == 'flip' and '.p/' in path else {'path': path}
                    return {'code': 'TLOG_PUBLISH_TILE', **fault, **named}
                computed = follow.range_hash(target['tree'], 0, old_size)
                if computed.hex() != old['rootHex'] and self.drop != 'the trees are not compared':
                    proof = [follow.range_hash(target['tree'], *part) for part in follow.proof_ranges(0, size, old_size)]
                    assert follow.holds(old_size, size, computed, bytes.fromhex(target['rootHex']), proof)
                    return {'code': 'TLOG_PUBLISH_FORK', 'evidence': {'storedSha256': sha(self.text().encode()).hex(), 'receivedSha256': sha(note_of(new).encode()).hex(),
                                                                      'computedRootHex': computed.hex(), 'proof': [item.hex() for item in proof]}}
        if how.get('replaceFails'):
            return {'code': 'TLOG_PUBLISH_STORE'}
        self.name, self.damaged = new, False
        return True


def derive(case, drop=None):
    size, exists = case['initial'], case['initial'] > 0
    publisher, answers, before = Publisher(case, drop), [], None
    publish = case['publish']

    def error(code, entries, size=None, cause=None, **more):
        value = {'expected': code, 'entries': entries, **more}
        if size is not None:
            value['size'] = str(size)
        if cause is not None:
            value['cause'] = cause
        return value

    def one(call):
        nonlocal size, exists, before
        fault, count = call.get('fault', {}), call['count']
        broken = fault.get('callback')
        leaked = {'thrown': fault.get('value')} if drop == 'every callback gives its cause' and fault else None
        start = before if call.get('repeats') else size
        if broken == 'read':
            return error('TLOG_COMMIT_READ', 'NOT_COMMITTED', cause=leaked)
        found = call.get('repeats') and size != start
        if not found:
            if broken == 'readFile':
                return error('TLOG_COMMIT_READ', 'NOT_COMMITTED', cause=leaked, path=last_file('tile/0/', size))
            if count:
                if broken == 'record':
                    return error('TLOG_COMMIT_RECORD', 'NOT_COMMITTED', cause=leaked)
                before = size
                if broken == 'replace':
                    size += count if fault.get('written') else 0
                    return error('TLOG_COMMIT_STORE', 'UNKNOWN', cause=leaked, previous=described(before))
                size, exists = size + count, True
        committed = ('COMMITTED', size) if count else ('NOT_COMMITTED', None)
        if broken == 'writeFile':
            return error('TLOG_COMMIT_FILE', *committed, cause=leaked, path=last_file('tile/entries/', size))
        if broken == 'clock':
            return error('TLOG_COMMIT_CLOCK', *committed, cause=leaked)
        if broken == 'sign':
            return error('TLOG_COMMIT_SIGNER', *committed, cause=leaked)
        new = f'n{size}'
        assert checkpoints[new]['rootHex'] == described(size)['rootHex']
        if 'checkpoint' in publish:
            result = publisher(new)
        elif 'returns' in publish:
            result = {'true': True, 'false': False}.get(publish['returns'], 'no answer')
        else:
            result = {'thrown': publish.get('throws', publish.get('rejects'))}
        if result is True or result is False:
            return {'expected': 'PUBLISHED' if result else 'KEPT', **described(size), 'noteSha256': sha(note_of(new).encode()).hex()}
        cause = result if isinstance(result, dict) else None
        if drop == 'undefined is no cause' and cause == {'thrown': 'undefined'} or drop == 'no cause':
            cause = None
        if drop == 'a wrong answer has a cause' and cause is None:
            cause = {'thrown': 'undefined'}
        if drop == 'the cause is only its code' and cause and 'evidence' in cause:
            cause = {'code': cause['code']}
        return error('TLOG_COMMIT_PUBLISH', *committed, cause=cause)

    for call in case['calls']:
        answers.append(one(call))
    text = publisher.text()
    return {'answers': answers, 'state': described(size) if exists else None, 'publishedSha256': None if text is None else sha(text.encode()).hex()}


FIELDS = ('answers', 'state', 'publishedSha256')
short = lambda case: case['id'].removeprefix('tlog-commit-publish-cause-')
stored_outcome = lambda case: {field: case[field] for field in FIELDS}
text_of = lambda answers: '_AND_'.join('_'.join(filter(None, (answer['expected'], answer.get('entries')))) for answer in answers)
key = shared.verifier_key(follow.verifier_text(vector['keys']['new']).encode(), 'log')
for name, item in checkpoints.items():
    assert item['size'] == item['tree']['size'] and root_of(item['tree']).hex() == item['rootHex'], name
    assert item['origin'] == vector['origin'] or name == 'elsewhere'
    key_name, identifier, payload = follow.split_line(lines[name]['text'])
    assert (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == lines[name]['timestamp'] == vector['at'], name
    assert shared.ml_dsa_verifies(key, item['origin'], int(item['size']), bytes.fromhex(item['rootHex']), payload), name
assert set(lines) == set(checkpoints) and len({case['id'] for case in vector['cases']}) == len(vector['cases'])
for case in vector['cases']:
    assert case['policy'] == ['log <new>', 'quorum none']
    assert derive(case) == stored_outcome(case), (case['id'], derive(case), stored_outcome(case))
    assert text_of(case['answers']) == case['expected'], case['id']

changed = lambda rule: {short(case) for case in vector['cases'] if derive(case, rule) != stored_outcome(case)}
where = lambda test: {short(case) for case in vector['cases'] if any(test(answer) for answer in case['answers'])}
code_of = lambda answer: answer.get('cause', {}).get('code')
controls = {
    'no cause': where(lambda answer: 'cause' in answer),
    'undefined is no cause': where(lambda answer: answer.get('cause') == {'thrown': 'undefined'}),
    'a wrong answer has a cause': where(lambda answer: answer['expected'] == 'TLOG_COMMIT_PUBLISH' and 'cause' not in answer),
    'every callback gives its cause': where(lambda answer: 'entries' in answer and answer['expected'] != 'TLOG_COMMIT_PUBLISH'),
    'the cause is only its code': where(lambda answer: code_of(answer) == 'TLOG_PUBLISH_FORK'),
    'the trees are not compared': where(lambda answer: code_of(answer) == 'TLOG_PUBLISH_FORK'),
}
for rule, expected in controls.items():
    assert changed(rule) == expected and expected, (rule, sorted(changed(rule) ^ expected))
forks = controls['the trees are not compared']
print(f"{len(vector['cases'])} cases, {len(controls['no cause'])} with a cause, {len(forks)} with a fork, {len(controls)} red controls")
