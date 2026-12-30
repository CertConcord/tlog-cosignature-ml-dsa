#!/usr/bin/env python3
"""Independently check vectors/tlog-publish-consistency.json.

Rebuilds the trees from their entries and derives each result, tile read, call of the store
and item of evidence with an own model. The tree and tile rules are those of
tools/verify-checkpoint-follow-vectors.py, and the policy rules those of
tools/tlog_policy_verify.py. Each red control changes one rule and must change exactly the
named cases.
"""

import importlib.util
import json
from pathlib import Path

from superseded_index import present_case

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared, sha = follow.shared, follow.sha
raw = (root / 'vectors/tlog-publish-consistency.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector = json.loads(raw)
follow.vector = vector  # The prefix of the entries.
checkpoints, skew = vector['checkpoints'], vector['maxFutureSkew']
vkeys = {name: follow.verifier_text(key) for name, key in vector['keys'].items()}
LATER = 2 ** 53 - 1


def policy_of(lines):
    text = '\n'.join(lines) + '\n'
    for name, value in vkeys.items():
        text = text.replace(f'<{name}>', value)
    return shared.parse_policy(text.encode())


class Note:
    def __init__(self, side):
        item = checkpoints[side['checkpoint']]
        self.origin, self.size, self.root, self.tree = item['origin'], int(item['size']), bytes.fromhex(item['rootHex']), item['tree']
        self.text = f"{self.origin}\n{self.size}\n{shared.base64.b64encode(self.root).decode()}\n\n" + ''.join(vector['lines'][name]['text'] for name in side['lines'])

    def met(self, policy, at, allowed=skew):
        """Whether the quorum is met. Raises Refused for a bad line."""
        return shared.check_note(self.text, policy, {'at': at, 'maxFutureSkew': allowed})[0] == 'VALID'

    def ever(self, policy):
        return self.met(policy, LATER, 0)


def join_lines(stored, new, policy, at):
    """The new note with the later line of each listed key; both notes have one tree."""
    keys = [*policy[0], *policy[1].values()]
    rows = [{follow.split_line(line)[:2]: (follow.split_line(line)[2], line) for line in note.text.split('\n\n', 1)[1].splitlines(keepends=True)} for note in (stored, new)]
    text = new.text.split('\n\n', 1)[0] + '\n\n'
    for key in keys:
        found = [row[key[:2]] for row in rows if key[:2] in row]
        if found:
            text += max(found, key=lambda pair: int.from_bytes(pair[0][:8], 'big') if int.from_bytes(pair[0][:8], 'big') <= at + skew else -1)[1]
    return text


def tile_fault(case, reads):
    """(fault, path, number of reads) or None."""
    tile = case.get('tile', {})
    if 'fails' in tile:
        return None, tile['fails'], reads.index(tile['fails']) + 1
    for name in ('absent', 'cut', 'full'):
        if name in tile:
            assert tile[name] in reads
            return 'TLOG_TILES_LENGTH', tile[name], len(reads)
    if 'flip' in tile:
        assert tile['flip'] in reads
        return 'TLOG_TILES_ROOT', None if '.p/' in tile['flip'] else tile['flip'], len(reads)
    if 'from' in tile:
        assert checkpoints[tile['from']]['rootHex'] != checkpoints[case['note']['checkpoint']]['rootHex'] and all('.p/' in path for path in reads)
        return 'TLOG_TILES_ROOT', None, len(reads)
    return None


def derive(case, drop=None):
    policy, note, times = policy_of(case['policy']), Note(case['note']), case.get('times', [vector['at']])
    stored = case['stored'] and Note(case['stored'])
    lost, reads, calls, clock, compared = list(case.get('lost', [])), [], [], 0, None
    final = [stored.text if stored else None]

    def result(expected, **extra):
        value = {'expected': expected, **{k: v for k, v in extra.items() if v is not None}, 'tileReads': reads, 'clockReads': clock, 'storeCalls': calls,
                 'finalSha256': None if final[0] is None else sha(final[0].encode()).hex()}
        return value

    def now():
        nonlocal clock
        clock += 1
        return times[min(clock, len(times)) - 1]

    def answer(published, met):
        return result(f"{'PUBLISHED' if published else 'KEPT'}_{'MET' if met else 'UNMET'}")

    policy_code = follow.policy_result(note.text, policy, {'at': now(), 'maxFutureSkew': skew})
    if policy_code not in ('MET', 'TLOG_POLICY_QUORUM_NOT_MET'):
        return result(policy_code)
    while True:
        calls.append('read')
        at = now()
        met, text = note.met(policy, at), note.text
        if stored:
            try:
                stored_met = stored.met(policy, at)
            except shared.Refused:
                return result('TLOG_PUBLISH_STORED')
            if stored.origin != note.origin:
                return result('TLOG_PUBLISH_ORIGIN')
            # A stored empty tree with another root is found without tiles.
            if stored.size == 0 and stored.root != follow.EMPTY and note.size > 0 and drop != 'an empty tree is a prefix':
                return result('TLOG_PUBLISH_FORK', evidence={'storedSha256': sha(stored.text.encode()).hex(), 'receivedSha256': sha(note.text.encode()).hex(), 'computedRootHex': None, 'proof': []})
            if note.size < stored.size:
                return answer(False, stored_met)
            if note.size == stored.size:
                if note.root != stored.root:
                    return result('TLOG_PUBLISH_ROOT')
                text = join_lines(stored, note, policy, at)
                met = shared.check_note(text, policy, {'at': at, 'maxFutureSkew': skew})[0] == 'VALID'
            keep = lambda: note.size > stored.size and not met and stored.ever(policy)
            if drop != 'compared after the quorum' and keep():
                return answer(False, stored_met)
            place = (stored.size, stored.root)
            again = compared is None or (compared[0] != place[0] and drop != 'the size is remembered') or (compared[1] != place[1] and drop != 'the root is remembered')
            if drop == 'every attempt is compared':
                again = True
            if not case.get('withoutTiles') and note.size > stored.size and again:
                compared = place
                evidence = lambda root_hex, proof: {'storedSha256': sha(stored.text.encode()).hex(), 'receivedSha256': sha(note.text.encode()).hex(), 'computedRootHex': root_hex, 'proof': proof}
                if stored.size == 0:
                    if stored.root != follow.EMPTY and drop != 'an empty tree is a prefix':
                        return result('TLOG_PUBLISH_FORK', evidence=evidence(None, []))
                else:
                    needed = follow.tiles_for(note.size, stored.size)
                    problem = tile_fault(case, needed)
                    if problem:
                        fault, path, count = problem
                        reads.extend(needed[:count])
                        return result('TLOG_PUBLISH_FORK' if drop == 'a tile fault is a fork' else 'TLOG_PUBLISH_TILE', fault=fault, path=path)
                    reads.extend(needed)
                    computed = follow.range_hash(note.tree, 0, stored.size)
                    if computed != stored.root and drop != 'the trees are not compared':
                        proof = [follow.range_hash(note.tree, *part).hex() for part in follow.proof_ranges(0, note.size, stored.size)]
                        return result('TLOG_PUBLISH_FORK', evidence=evidence(computed.hex(), proof))
                    if drop != 'one time for the attempt':
                        at = now()
                        if at < 0:
                            return result('TLOG_PUBLISH_CLOCK')
                        try:
                            met = note.met(policy, at)
                        except shared.Refused as refused:
                            return result(str(refused))
                        try:
                            stored_met = stored.met(policy, at)
                        except shared.Refused:
                            return result('TLOG_PUBLISH_STORED')
                        if drop != 'written when the quorum is lost' and keep():
                            return answer(False, stored_met)
            if drop == 'compared after the quorum' and keep():
                return answer(False, stored_met)
        calls.append('replace')
        if lost:
            stored = Note(lost.pop(0))
            final[0] = stored.text
            continue
        final[0] = text
        return answer(True, met)


FIELDS = ('expected', 'fault', 'path', 'tileReads', 'clockReads', 'storeCalls', 'finalSha256', 'evidence')
short = lambda case: case['id'].removeprefix('tlog-publish-consistency-')
stored_outcome = lambda case: {field: case[field] for field in FIELDS if field in case}
for name, item in checkpoints.items():
    assert item['size'] == item['tree']['size'] and (follow.range_hash(item['tree'], 0, int(item['size'])).hex() == item['rootHex']) != item.get('rootIsNotOfTree', False), name
for name, line in vector['lines'].items():
    key = shared.verifier_key(vkeys[line['key']].encode(), vector['keys'][line['key']]['role'])
    key_name, identifier, payload = follow.split_line(line['text'])
    target = checkpoints[line['checkpoint']]
    assert (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == line['timestamp'], name
    assert shared.ml_dsa_verifies(key, target['origin'], int(target['size']), bytes.fromhex(target['rootHex']), payload) != line.get('damaged', False), name
assert len({case['id'] for case in vector['cases']}) == len(vector['cases'])
expectations = {case['id']: stored_outcome(present_case(case)) for case in vector['cases']}
for case in vector['cases']:
    expected, outcome = expectations[case['id']], derive(case)
    assert outcome == expected, (case['id'], outcome, expected)
    if expected['expected'] == 'TLOG_PUBLISH_FORK':
        old, new, evidence = Note((case.get('lost') or [case['stored']])[-1]), Note(case['note']), expected['evidence']
        proof = [bytes.fromhex(item) for item in evidence['proof']]
        if old.size == 0:
            assert old.root != follow.EMPTY and evidence['computedRootHex'] is None and not proof
        else:
            computed = bytes.fromhex(evidence['computedRootHex'])
            assert computed != old.root and follow.holds(old.size, new.size, computed, new.root, proof), case['id']

wrong_zero = next(case for case in vector['cases'] if short(case) == 'fork-of-an-empty-tree-with-another-root')
assert derive({**wrong_zero, 'note': wrong_zero['stored'], 'stored': None}) == {
    'expected': 'TLOG_POLICY_EMPTY_ROOT', 'tileReads': [], 'clockReads': 1, 'storeCalls': [], 'finalSha256': None,
}

changed = lambda rule: {short(case) for case in vector['cases'] if derive(case, rule) != expectations[case['id']]}
by_id = {short(case): expectations[case['id']] for case in vector['cases']}
forks = {name for name, expected in by_id.items() if expected['expected'] == 'TLOG_PUBLISH_FORK'}
empty = {'fork-of-an-empty-tree-with-another-root', 'lost-to-an-empty-tree-with-the-same-root', 'empty-tree-with-another-root-without-tiles'}
read_twice = {name for name, expected in by_id.items()
              if expected['clockReads'] > 1 + expected['storeCalls'].count('read') or expected['expected'] == 'TLOG_PUBLISH_CLOCK'}
controls = {
    'the trees are not compared': forks - empty,
    'an empty tree is a prefix': empty,
    'a tile fault is a fork': {name for name, expected in by_id.items() if expected['expected'] == 'TLOG_PUBLISH_TILE'},
    'compared after the quorum': {'kept-for-its-quorum', 'kept-for-its-quorum-and-a-fork'},
    'one time for the attempt': read_twice,
    'written when the quorum is lost': {'clock-goes-back-and-the-stored-quorum-is-kept'},
    'every attempt is compared': {'lost-to-the-same-tree'},
    'the root is remembered': {'lost-to-a-fork-of-the-same-size'},
}
for rule, expected in controls.items():
    assert changed(rule) == expected and expected, (rule, sorted(changed(rule) ^ expected))
print(f"{len(vector['cases'])} publications, {len(forks)} forks with evidence, {len(controls)} red controls")
