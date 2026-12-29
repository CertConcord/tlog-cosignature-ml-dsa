#!/usr/bin/env python3
"""Independently check vectors/tlog-proof-renewal.json.

Rebuilds the trees from their entries, writes each old and new file itself and derives each
result, tile read and item of evidence. The tree and tile rules are those of
tools/verify-checkpoint-follow-vectors.py, and the policy rules those of
tools/tlog_policy_verify.py. Each red control changes one rule and must change exactly the
named cases. A case has at most one tile with a fault.
"""

import importlib.util
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared, sha, b64 = follow.shared, follow.sha, lambda data: follow.shared.base64.b64encode(data).decode()
raw = (root / 'vectors/tlog-proof-renewal.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector = json.loads(raw)
follow.vector = vector  # The prefix of the entries.
for path, digest in vector['sourceVectors'].items():
    assert sha((root / path).read_bytes()).hex() == digest, path
skew, at = vector['maxFutureSkew'], vector['at']
vkeys = {**follow.policies['vkeys'], **{name: follow.verifier_text(key) for name, key in vector['keys'].items()}}
texts = {**follow.policies['lines'], **{name: line['text'] for name, line in vector['lines'].items()}}
ONE = {**follow.rotation['checkpoints']['one'], 'tree': {'kind': 'records', 'size': '1', 'changed': {'0': 'extension-leaf'}}}
checkpoints = {'one': ONE, **vector['checkpoints']}


def policy_of(lines):
    return shared.parse_policy(('\n'.join(re.sub(r'<([a-z0-9-]+)>', lambda match: vkeys[match[1]], line) for line in lines) + '\n').encode())


def note_of(side):
    item = checkpoints[side['checkpoint']]
    return f"{item['origin']}\n{item['size']}\n{b64(bytes.fromhex(item['rootHex']))}\n\n" + ''.join(texts[name] for name in side['lines'])


def leaf_of(tree, index):
    return follow.range_hash(tree, index, index + 1)


def siblings(lo, hi, index):
    """The ranges of the inclusion proof of one entry, from the leaf to the root."""
    if hi - lo == 1:
        return []
    middle = lo + follow.largest_split(hi - lo)
    if index < middle:
        return [*siblings(lo, middle, index), (middle, hi)]
    return [*siblings(middle, hi, index), (lo, middle)]


def climb(leaf, index, size, hashes):
    """RFC 9162 Section 2.1.3.2. Returns the root, or None for a proof of a wrong length."""
    fn, sn, node = index, size - 1, leaf
    for item in hashes:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            node = follow.join(item, node)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            node = follow.join(node, item)
        fn, sn = fn >> 1, sn >> 1
    return node if sn == 0 else None


def file_of(index, hashes, note, extra):
    line = '' if extra is None else f'extra {b64(extra)}\n'
    return (f'c2sp.org/tlog-proof@v1\n{line}index {index}\n' + ''.join(b64(item) + '\n' for item in hashes) + '\n' + note).encode()


def check(note, policy, settings):
    """The error code of a checkpoint, or its summary."""
    try:
        code, counted, _, logs = shared.check_note(note, policy, settings)
    except shared.Refused as refused:
        return str(refused)
    if code != 'VALID':
        return code
    return {'size': note.split('\n')[1], 'logs': logs, 'witnesses': [{'keyName': item['keyName'], 'timestamp': str(item['timestamp'])} for item in counted]}


def tile_fault(tile, wanted, next_id):
    """(code, path, number of reads) for the first fault in one group of tiles, or None."""
    assert len(tile) <= 1, tile
    for name, code in (('fails', 'TLOG_PROOF_RENEWAL_TILE'), ('absent', 'TLOG_TILES_LENGTH'), ('cut', 'TLOG_TILES_LENGTH'), ('flip', 'TLOG_TILES_ROOT')):
        if tile.get(name) in wanted:
            path = tile[name]
            return code, None if name == 'flip' and '.p/' in path else path, wanted.index(path) + 1 if name == 'fails' else len(wanted)
    if 'from' in tile:
        assert checkpoints[tile['from']]['rootHex'] != checkpoints[next_id]['rootHex'] and all('.p/' in path for path in wanted)
        return 'TLOG_TILES_ROOT', None, len(wanted)
    return None


def derive(case, drop=None):
    old, new, tile = checkpoints[case['old']['checkpoint']], checkpoints[case['next']['checkpoint']], case.get('tile', {})
    index, old_size, new_size = int(case['old']['index']), int(old['size']), int(new['size'])
    old_note, new_note, reads = note_of(case['old']), note_of(case['next']), []
    hashes = [follow.range_hash(old['tree'], *part) for part in siblings(0, old_size, index)]
    if case['old'].get('damaged'):
        hashes[0] = bytes([hashes[0][0] ^ 1]) + hashes[0][1:]
    extra = bytes.fromhex(case['old']['extraHex']) if 'extraHex' in case['old'] else None
    old_file = file_of(index, hashes, old_note, extra)
    leaf = sha(b'\0' + case['leafEntry'].encode()) if 'leafEntry' in case else leaf_of(old['tree'], index)

    def result(expected, **more):
        return {'expected': expected, **{name: value for name, value in more.items() if value is not None}, 'oldFileSha256': sha(old_file).hex(), 'tileReads': reads}

    times = {'at': at, 'maxFutureSkew': skew}
    age = {'maxAge': case['maxAge']} if 'maxAge' in case else {}
    previous = check(old_note, policy_of(case['policy']), {**times, **(age if drop == 'the age is for both' else {})})
    if isinstance(previous, str) and drop != 'the old file is not checked':
        return result(previous, part='previous')
    if climb(leaf, index, old_size, hashes) != bytes.fromhex(old['rootHex']) and drop != 'the old proof is not checked':
        return result('TLOG_PROOF_INCLUSION', part='previous')
    renewed = check(new_note, policy_of(case['policy' if drop == 'the old policy for both' else 'newPolicy']), {**times, **age})
    if isinstance(renewed, str):
        return result(renewed, part='renewed')
    if old['origin'] != new['origin'] and drop != 'the origins are not compared':
        return result('TLOG_PROOF_RENEWAL_ORIGIN')
    if new_size < old_size:
        return result('TLOG_PROOF_RENEWAL_FORK' if drop == 'a smaller tree is a fork' else 'TLOG_PROOF_RENEWAL_SIZE')

    def fork(computed, proof):
        return result('TLOG_PROOF_RENEWAL_FORK', evidence={'storedSha256': sha(old_note.encode()).hex(), 'receivedSha256': sha(new_note.encode()).hex(),
                                                          'computedRootHex': computed and computed.hex(), 'proof': [item.hex() for item in proof]})

    if new_size == old_size:
        if old['rootHex'] != new['rootHex'] and drop != 'roots of one size are not compared':
            return fork(None, [])
        groups = []
    else:
        groups = [follow.tiles_for(new_size, old_size)]
    path = siblings(0, new_size, index)
    groups.append(follow.tiles_of(new_size, [(index, index + 1), *path]) if path else [])
    for number, wanted in enumerate(groups):
        fault = tile_fault(tile, wanted, case['next']['checkpoint'])
        unread = [name for name in wanted if name not in reads]
        if fault:
            code, name, count = fault
            reads.extend(unread[:unread.index(name) + 1] if code == 'TLOG_PROOF_RENEWAL_TILE' else unread)
            return result('TLOG_PROOF_RENEWAL_FORK' if drop == 'a tile fault is a fork' else code, path=name)
        reads.extend(unread)
        if len(groups) == 2 and number == 0:
            computed = follow.range_hash(new['tree'], 0, old_size)
            if computed.hex() != old['rootHex'] and drop != 'the trees are not compared':
                return fork(computed, [follow.range_hash(new['tree'], *part) for part in follow.proof_ranges(0, new_size, old_size)])
    proof = [follow.range_hash(new['tree'], *part) for part in path]
    if climb(leaf, index, new_size, proof) != bytes.fromhex(new['rootHex']):
        return result('TLOG_PROOF_INCLUSION')
    new_file = file_of(index, proof, new_note, extra if extra or drop == 'an empty extra line is kept' else None)
    return {**result('RENEWED'), 'fileSha256': sha(new_file).hex(), 'previous': previous, 'renewed': renewed}


FIELDS = ('expected', 'part', 'path', 'oldFileSha256', 'tileReads', 'fileSha256', 'previous', 'renewed', 'evidence')
short = lambda case: case['id'].removeprefix('tlog-proof-renewal-')
stored_outcome = lambda case: {field: case[field] for field in FIELDS if field in case}
for name, item in checkpoints.items():
    assert str(item['size']) == item['tree']['size'] and follow.range_hash(item['tree'], 0, int(item['size'])).hex() == item['rootHex'], name
for name, line in vector['lines'].items():
    assert vector['keys'][line['key']]['algorithm'] == 'ml-dsa-87'
    key = shared.verifier_key(vkeys[line['key']].encode(), vector['keys'][line['key']]['role'])
    key_name, identifier, payload = follow.split_line(line['text'])
    target = checkpoints[line['checkpoint']]
    assert (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == line['timestamp'], name
    assert shared.ml_dsa_verifies(key, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload) != line.get('damaged', False), name
assert len({case['id'] for case in vector['cases']}) == len(vector['cases'])
for case in vector['cases']:
    assert derive(case) == stored_outcome(case), (case['id'], derive(case), stored_outcome(case))
    if case['expected'] == 'TLOG_PROOF_RENEWAL_FORK':
        old, new, evidence = checkpoints[case['old']['checkpoint']], checkpoints[case['next']['checkpoint']], case['evidence']
        if int(old['size']) == int(new['size']):
            assert old['rootHex'] != new['rootHex'] and evidence['computedRootHex'] is None and not evidence['proof']
        else:
            computed = bytes.fromhex(evidence['computedRootHex'])
            assert computed.hex() != old['rootHex'] and follow.holds(int(old['size']), int(new['size']), computed, bytes.fromhex(new['rootHex']),
                                                                     [bytes.fromhex(item) for item in evidence['proof']]), case['id']

changed = lambda rule: {short(case) for case in vector['cases'] if derive(case, rule) != stored_outcome(case)}
where = lambda test: {short(case) for case in vector['cases'] if test(case)}
same_size = lambda case: case['old']['checkpoint'][1:] == case['next']['checkpoint'][1:]
controls = {
    'the old file is not checked': where(lambda case: case.get('part') == 'previous' and case['expected'].startswith('TLOG_POLICY')),
    'the old proof is not checked': {'old-proof-is-damaged', 'another-leaf'},
    # The summary of a result names a log key by its name and algorithm, which are equal for both keys.
    'the old policy for both': where(lambda case: case.get('part') != 'previous') - {'fork-with-both-lines', 'new-checkpoint-with-both-lines', 'both-log-keys-and-only-the-old-mldsa44-line', 'both-log-keys-and-only-the-old-line'},
    'the age is for both': {'maximum-age-is-for-the-new-checkpoint'},
    'the origins are not compared': {'another-log-with-the-same-tree', 'another-log-with-a-smaller-tree', 'another-log-with-a-larger-tree'},
    'a smaller tree is a fork': {'one-entry-less', 'smaller-and-another-tree'},
    'roots of one size are not compared': where(lambda case: case['expected'] == 'TLOG_PROOF_RENEWAL_FORK' and same_size(case)),
    'the trees are not compared': where(lambda case: case['expected'] == 'TLOG_PROOF_RENEWAL_FORK' and not same_size(case)),
    'a tile fault is a fork': where(lambda case: case['expected'].startswith('TLOG_TILES_') or case['expected'] == 'TLOG_PROOF_RENEWAL_TILE'),
    'an empty extra line is kept': {'extra-data-of-zero-bytes'},
}
for rule, expected in controls.items():
    assert changed(rule) == expected and expected, (rule, sorted(changed(rule) ^ expected))
# Without the comparison, a file is written for each fork that does not change the entry itself.
written = {short(case) for case in vector['cases'] if case['expected'] == 'TLOG_PROOF_RENEWAL_FORK'
           and any(derive(case, rule)['expected'] == 'RENEWED' for rule in ('the trees are not compared', 'roots of one size are not compared'))}
assert written == {'fork-in-another-entry', 'fork-with-the-same-size-in-another-entry', 'fork-in-the-last-entry-of-the-old-tree'}, written
renewals = where(lambda case: case['expected'] == 'RENEWED')
forks = where(lambda case: case['expected'] == 'TLOG_PROOF_RENEWAL_FORK')
print(f"{len(vector['cases'])} cases, {len(renewals)} renewals, {len(forks)} forks with evidence, {len(controls)} red controls")
