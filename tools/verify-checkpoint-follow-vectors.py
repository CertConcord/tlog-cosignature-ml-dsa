#!/usr/bin/env python3
"""Independently check vectors/checkpoint-follow.json.

Rebuilds the trees from their records, derives the result of each comparison, the tiles
it reads and the evidence without the Node reference, and compares them with the stored
ones afterwards. The evidence cases are checked from the two notes, the computed root and
the proof alone. Policies and signatures use tools/tlog_policy_verify.py. Red controls
change one rule each and must change exactly the listed outcomes.
"""

import functools
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from superseded_index import present_case

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
sha = lambda data: hashlib.sha256(data).digest()
join = lambda left, right: sha(b'\1' + left + right)
EMPTY = sha(b'')
vector = json.loads((root / 'vectors/checkpoint-follow.json').read_bytes())
start, skew = vector['at'], vector['maxFutureSkew']
sources = {}
for path, expected in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert sha(data).hex() == expected, path
    sources[Path(path).stem] = json.loads(data)
rotation, policies = sources['key-rotation'], sources['tlog-policy']
checkpoints = {'one': rotation['checkpoints']['one'], **vector['checkpoints']}

# Verifier keys and lines.
SPKI = {'ed25519': ('302a300506032b6570032100', b'\x01'), 'ml-dsa-44': ('30820532300b06096086480165030403110382052100', b'\x06'),
        'ml-dsa-87': ('30820a32300b060960864801650304031303820a2100', shared.PRIVATE)}


def verifier_text(key):
    prefix, kind = SPKI[key['algorithm']]
    spki, name = bytes.fromhex(key['spkiHex']), key['name'].encode()
    assert spki.startswith(bytes.fromhex(prefix))
    material = kind + spki[len(prefix) // 2:]
    hinted = key['role'] == 'witness' and key['algorithm'] == 'ml-dsa-87'
    identifier = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki if hinted else name + b'\n' + material)[:4]
    return f"{key['name']}+{identifier.hex()}+{shared.base64.b64encode(material).decode()}"


vkeys = {**policies['vkeys'], **{name: verifier_text(key) for name, key in {**rotation['keys'], **vector['keys']}.items()}}
texts = {**policies['lines'], **{name: line['text'] for name, line in {**rotation['lines'], **vector['lines']}.items()}}


def split_line(text):
    dash, name, encoded = text[:-1].split(' ')
    data = shared.strict_base64(encoded)
    assert dash == '\u2014' and text.endswith('\n')
    return name, data[:4], data[4:]


def signs(key, checkpoint, payload):
    """Whether the log signed this origin, size and root, at any time but zero."""
    if key[2] == 'ed25519':
        return len(payload) == 64 and shared.ed25519.verify(key[3], checkpoint['body'].encode(), payload)
    return payload[:8] != bytes(8) and shared.ml_dsa_verifies(key, checkpoint['origin'], checkpoint['size'], checkpoint['root'], payload)


# Trees. Entry i of a `records` tree is the prefix and i, or its text in `changed`.
def largest_split(count):
    return 1 << (count - 1).bit_length() - 1


@functools.lru_cache(None)
def equal_hash(count):
    if count == 1:
        return sha(b'\0' + vector['recordPrefixAscii'].encode())
    k = largest_split(count)
    return join(equal_hash(k), equal_hash(count - k))


@functools.lru_cache(None)
def record_hash(changed, lo, hi):
    if hi - lo == 1:
        return sha(b'\0' + dict(changed).get(str(lo), f"{vector['recordPrefixAscii']}{lo}").encode())
    middle = lo + largest_split(hi - lo)
    return join(record_hash(changed, lo, middle), record_hash(changed, middle, hi))


def range_hash(tree, lo, hi):
    if lo == hi:
        return EMPTY
    return equal_hash(hi - lo) if tree['kind'] == 'equal' else record_hash(tuple(sorted(tree.get('changed', {}).items())), lo, hi)



def proof_ranges(lo, hi, m, known=True):
    """The ranges of an RFC 6962 consistency proof from the first m leaves of [lo, hi)."""
    if m == hi - lo:
        return [] if known else [(lo, hi)]
    k = largest_split(hi - lo)
    if m <= k:
        return [*proof_ranges(lo, lo + k, m, known), (lo + k, hi)]
    return [*proof_ranges(lo + k, hi, m - k, False), (lo, lo + k)]


def tile_path(level, index, width):
    digits = str(index)
    digits = digits.zfill(-(-len(digits) // 3) * 3)
    groups = [digits[i:i + 3] for i in range(0, len(digits), 3)]
    return f"tile/{level}/{''.join(f'x{group}/' for group in groups[:-1])}{groups[-1]}" + ('' if width == 256 else f'.p/{width}')


def tiles_for(size, m):
    return tiles_of(size, [(0, m), *proof_ranges(0, size, m)])


def tiles_of(size, ranges):
    needed = set()
    for lo, hi in [(0, size), *ranges]:
        while lo < hi:
            step = hi - lo if (hi - lo) & (hi - lo - 1) == 0 else largest_split(hi - lo)
            level = (step.bit_length() - 1) // 8
            index = lo >> 8 * level >> 8
            while True:
                width = min(256, (size >> 8 * level) - 256 * index)
                needed.add((width == 256, -level, index, width))
                if width < 256:
                    break
                level, index = level + 1, index >> 8
            lo += step
    return [tile_path(-level, index, width) for _, level, index, width in sorted(needed)]


def holds(m, n, first, second, proof):
    """RFC 9162 Section 2.1.4.2 for 0 < m < n, without a limit on the length."""
    path = [first, *proof] if m & (m - 1) == 0 else list(proof)
    if not path:
        return False
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for item in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = join(item, fr), join(item, sr)
            while fn and not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = join(sr, item)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and fr == first and sr == second


def read_side(side, policy, need_time=False, any_name=False):
    item = checkpoints[side['checkpoint']]
    node, size = bytes.fromhex(item['rootHex']), int(item['size'])
    body = f"{item['origin']}\n{size}\n{shared.base64.b64encode(node).decode()}\n" + (item['extension'] + '\n' if 'extension' in item else '')
    checkpoint = {'origin': item['origin'], 'size': size, 'root': node, 'body': body, 'note': body + '\n' + ''.join(texts[name] for name in side['lines'])}
    rows = {split_line(texts[name])[:2]: split_line(texts[name])[2] for name in side['lines']}
    in_time = lambda key, payload: key[2] == 'ed25519' or int.from_bytes(payload[:8], 'big') <= start + skew
    checkpoint['logs'] = [{'keyName': key[0], 'keyIDHex': key[1].hex(), 'algorithm': key[2]} for key in policy[0]
                          if (any_name or key[0] == item['origin']) and key[:2] in rows and signs(key, checkpoint, rows[key[:2]])
                          and (not need_time or in_time(key, rows[key[:2]]))]
    return checkpoint


def read_policy(lines, *, count_ml_dsa_44=False):
    text = '\n'.join(re.sub(r'<([a-z0-9-]+)>', lambda match: vkeys[match[1]], line) for line in lines) + '\n'
    return shared.parse_policy(text.encode(), count_ml_dsa_44=count_ml_dsa_44)


def policy_result(note, policy, settings):
    try:
        code = shared.check_note(note, policy, settings)[0]
    except shared.Refused as error:
        return str(error)
    size, root = note.split('\n', 3)[1:3]
    if int(size) == 0 and shared.strict_base64(root) != EMPTY:
        return 'TLOG_POLICY_EMPTY_ROOT'
    return 'MET' if code == 'VALID' else code


def contradicts(a, b):
    return any(c['size'] == 0 and c['root'] != EMPTY for c in (a, b)) or (a['size'] == b['size'] and a['root'] != b['root'])


def derive(case, trust_computed=False, ignore_same_size=False, policy_first=False, need_time=False, tile_is_fork=False, any_name=False):
    policy, reads = read_policy(case['policy']), []
    stored, received = (read_side(case[name], policy, need_time, any_name) for name in ('stored', 'received'))
    results = [policy_result(stored['note'], policy, {'at': start, 'maxFutureSkew': skew}),
               policy_result(received['note'], policy, {'at': start, 'maxFutureSkew': skew, **({'maxAge': case['maxAge']} if 'maxAge' in case else {})})]
    if policy_first and results != ['MET', 'MET']:
        return {'expected': next(code for code in results if code != 'MET'), 'tileReads': reads}
    for name, side in (('stored', stored), ('received', received)):
        if not side['logs']:
            return {'expected': 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', 'note': name, 'tileReads': reads}
    if stored['origin'] != received['origin']:
        return {'expected': 'CHECKPOINT_FOLLOW_ORIGIN', 'tileReads': reads}

    def verdict(code, evidence=None):
        return {'expected': code, 'tileReads': reads, 'storedResult': {'policy': results[0], 'logs': stored['logs']},
                'receivedResult': {'policy': results[1], 'logs': received['logs']}, **({'evidence': evidence} if evidence else {})}

    if contradicts(stored, received) and not (ignore_same_size and stored['size'] == received['size']):
        return verdict('INCONSISTENT', {'computedRootHex': None, 'proof': []})
    if stored['size'] == received['size']:
        return verdict('SAME')
    newer = received['size'] > stored['size']
    (small, _), (large, side) = sorted([(stored, case['stored']), (received, case['received'])], key=lambda pair: pair[0]['size'])
    if small['size']:
        tree = checkpoints[side['checkpoint']]['tree']
        reads.extend(tiles_for(large['size'], small['size']))
        fault = case.get('tile', {})
        problem = None
        if 'fails' in fault:
            problem = {'expected': 'CHECKPOINT_FOLLOW_TILE', 'path': fault['fails']}
        elif 'absent' in fault or 'cut' in fault:
            problem = {'expected': 'TLOG_TILES_LENGTH', 'path': fault.get('absent', fault.get('cut'))}
        elif 'flip' in fault:
            problem = {'expected': 'TLOG_TILES_ROOT', **({} if '.p/' in fault['flip'] else {'path': fault['flip']})}
        elif 'from' in fault:
            other = checkpoints[fault['from']]
            assert range_hash(other['tree'], 0, large['size']) != large['root'] and all('.p/' in path for path in reads)
            problem = {'expected': 'TLOG_TILES_ROOT'}
        if problem and tile_is_fork:
            return {'expected': 'INCONSISTENT', 'tileReads': reads}
        if problem:
            assert not {'fails', 'absent', 'cut', 'flip'} & fault.keys() or set(fault.values()) <= set(reads)
            return {**problem, 'tileReads': reads}
        computed = range_hash(tree, 0, small['size'])
        if computed != small['root'] and not trust_computed:
            return verdict('INCONSISTENT', {'computedRootHex': computed.hex(), 'proof': [range_hash(tree, *part).hex() for part in proof_ranges(0, large['size'], small['size'])]})
    return verdict('NEWER' if newer else 'OLDER')


# One hash for each level of the largest tree, and one for the last complete subtree of the smaller one.
MAX_PROOF = (2**64 - 2).bit_length() + 1


def check_evidence(case, skip_difference=False, skip_proof=False, skip_signature=False, any_name=False):
    policy = read_policy(case['policy'])
    stored, received = (read_side(case[name], policy, any_name=any_name) for name in ('stored', 'received'))
    for name, side in (('stored', stored), ('received', received)):
        if not side['logs'] and not skip_signature:
            return {'expected': 'CHECKPOINT_FOLLOW_LOG_SIGNATURE', 'note': name}
    if stored['origin'] != received['origin']:
        return {'expected': 'CHECKPOINT_FOLLOW_ORIGIN'}
    computed, proof = case['evidence']['computedRootHex'], [bytes.fromhex(item) for item in case['evidence']['proof']]
    small, large = sorted([stored, received], key=lambda side: side['size'])
    if contradicts(stored, received):
        good = computed is None and not proof
    else:
        good = (computed is not None and len(proof) <= MAX_PROOF and 0 < small['size'] < large['size']
                and (skip_proof or holds(small['size'], large['size'], bytes.fromhex(computed), large['root'], proof))
                and (skip_difference or bytes.fromhex(computed) != small['root']))
    return {'expected': 'VALID', 'storedLogs': stored['logs'], 'receivedLogs': received['logs']} if good else {'expected': 'CHECKPOINT_FOLLOW_EVIDENCE'}


if __name__ == '__main__':
    for name, item in vector['checkpoints'].items():
        actual = range_hash(item['tree'], 0, int(item['size'])).hex()
        assert item['size'] == item['tree']['size'] and (actual == item['rootHex']) != item.get('rootIsNotOfTree', False), name
    CASE_FIELDS = ('expected', 'note', 'path', 'tileReads', 'storedResult', 'receivedResult', 'evidence')
    EVIDENCE_FIELDS = ('expected', 'note', 'storedLogs', 'receivedLogs')
    pick = lambda case, fields: {field: case[field] for field in fields if field in case}
    short = lambda case: case['id'].removeprefix('checkpoint-follow-').removeprefix('evidence-')
    everything = vector['cases'] + vector['evidenceCases']
    assert (len(vector['cases']), len(vector['evidenceCases'])) == (49, 38) and len({case['id'] for case in everything}) == 87
    expected_cases = {}
    for case in vector['cases']:
        expected = pick(present_case(case), CASE_FIELDS)
        expected_cases[case['id']] = expected
        assert derive(case) == expected, (case['id'], derive(case))
    for case in vector['evidenceCases']:
        assert check_evidence(case) == pick(case, EVIDENCE_FIELDS), (case['id'], check_evidence(case))
    for name, line in vector['lines'].items():
        role = vector['keys'][line['key']]['role']
        key, (key_name, identifier, payload) = shared.verifier_key(vkeys[line['key']].encode(), role), split_line(line['text'])
        target = checkpoints[line['checkpoint']]
        assert (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == int(line['timestamp']), name
        assert shared.ml_dsa_verifies(key, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload) != line.get('damaged', False), name

    changed = lambda **rule: {short(case) for case in vector['cases'] if derive(case, **rule)['expected'] != case['expected']}
    changed_evidence = lambda **rule: {short(case) for case in vector['evidenceCases'] if check_evidence(case, **rule)['expected'] != case['expected']}
    forks = {short(case) for case in vector['cases'] if case['expected'] == 'INCONSISTENT'}
    with_tiles = {short(case) for case in vector['cases'] if case['expected'] == 'INCONSISTENT' and case['tileReads']}
    unmet = {short(case) for case in vector['cases'] if 'storedResult' in case and
             any(expected_cases[case['id']][side]['policy'] != 'MET' for side in ('storedResult', 'receivedResult'))}
    controls = {
        'the computed root is not compared with the signed root': (changed(trust_computed=True), with_tiles),
        'two roots for one size are accepted': (changed(ignore_same_size=True), {'fork-at-same-size', 'both-empty-trees-have-other-root'}),
        'the time of the log line is checked': (changed(need_time=True), {'fork-with-future-log-timestamp', 'fork-with-last-log-timestamp'}),
        'a line of another log counts': (changed(any_name=True) | changed_evidence(any_name=True), {'received-log-line-is-of-other-log', 'log-line-is-of-other-log'}),
        'a tile fault is a fork': (changed(tile_is_fork=True), {'tile-read-fails', 'tile-is-absent', 'tile-is-short', 'tile-is-damaged', 'full-tile-is-damaged', 'fork-with-tiles-of-the-stored-tree'}),
        'evidence with the signed root is accepted': (changed_evidence(skip_difference=True), {'consistent-checkpoints'}),
        'evidence with a failing proof is accepted': (changed_evidence(skip_proof=True), {'computed-root-changed', 'proof-changed', 'proof-is-short', 'proof-is-long', 'proof-has-65-hashes'}),
        'evidence without a log signature is accepted': (changed_evidence(skip_signature=True), {'log-line-is-damaged', 'log-key-is-not-listed', 'log-line-is-of-other-log'}),
    }
    stopped = changed(policy_first=True)
    unsigned = {short(case) for case in vector['cases'] if case['expected'] == 'CHECKPOINT_FOLLOW_LOG_SIGNATURE'}
    assert stopped == unmet | unsigned and len(unmet & forks) == 11, sorted(stopped)
    for control, (actual, expected) in controls.items():
        assert actual and actual == expected, (control, sorted(actual))
    print(f"checkpoint follow vectors verified: 49 comparisons, 38 evidence checks; a policy failure stops the comparison: {len(stopped)} changed;",
          '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
