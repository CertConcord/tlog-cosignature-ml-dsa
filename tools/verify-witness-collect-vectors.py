#!/usr/bin/env python3
"""Independently check vectors/witness-collect.json.

Derives, without the Node reference, the requests that each scripted witness receives,
the tile reads, the result of each witness, the collected checkpoint and the quorum, and
compares them with the stored ones afterwards. Policies and signature checks use
tools/tlog_policy_verify.py. Red controls change one rule each and must change stored
outcomes.
"""

import base64
import hashlib
import importlib.util
import json
import itertools
import re
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
sha = lambda data: hashlib.sha256(data).digest()
digest = lambda text: sha(text.encode()).hex()
b64 = lambda data: base64.b64encode(data).decode()
vector = json.loads((root / 'vectors/witness-collect.json').read_bytes())
start, skew = vector['at'], vector['maxFutureSkew']
sources = {}
for path, expected in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert sha(data).hex() == expected, path
    sources[Path(path).stem] = json.loads(data)
rotation, policies = sources['key-rotation'], sources['tlog-policy']

leaf = [sha(b'\0' + rotation['records'][name].encode()) for name in ('a', 'b')]
checkpoints = {name: (c['origin'], c['size'], bytes.fromhex(c['rootHex'])) for name, c in rotation['checkpoints'].items()}
assert checkpoints['next'][1:] == (2, sha(b'\1' + leaf[0] + leaf[1]))

SPKI = {'ed25519': '302a300506032b6570032100', 'ml-dsa-44': '30820532300b06096086480165030403110382052100', 'ml-dsa-87': '30820a32300b060960864801650304031303820a2100'}
TYPE = {'ed25519': b'\x01', 'ml-dsa-44': b'\x06', 'ml-dsa-87': shared.PRIVATE}


def verifier_text(key):
    spki, prefix, name = bytes.fromhex(key['spkiHex']), bytes.fromhex(SPKI[key['algorithm']]), key['name'].encode()
    assert spki.startswith(prefix)
    material = TYPE[key['algorithm']] + spki[len(prefix):]
    hinted = key['role'] == 'witness' and key['algorithm'] == 'ml-dsa-87'
    identifier = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki if hinted else name + b'\n' + material)[:4]
    return f"{key['name']}+{identifier.hex()}+{b64(material)}"


vkeys = {**policies['vkeys'], **{name: verifier_text(key) for name, key in {**rotation['keys'], **vector['keys']}.items()}}
texts = {**policies['lines'], **{name: line['text'] for name, line in {**rotation['lines'], **vector['lines']}.items()}}


def split(text):
    dash, name, encoded = text[:-1].split(' ')
    data = shared.strict_base64(encoded)
    assert dash == '\u2014' and text.endswith('\n')
    return name, data[:4], data[4:]


def ml_dsa_valid(key, checkpoint, payload):
    return shared.ml_dsa_verifies(key, *checkpoints[checkpoint], payload)


for name, line in vector['lines'].items():
    key, (key_name, identifier, payload) = shared.verifier_key(vkeys[line['key']].encode(), 'witness'), split(line['text'])
    assert key[2] == 'ml-dsa-87' and (key_name, identifier) == key[:2] and int.from_bytes(payload[:8], 'big') == line['timestamp']
    assert ml_dsa_valid(key, line['checkpoint'], payload) != line.get('damaged', False), name


def subproof(m, leaves, known=True):
    """SUBPROOF of RFC 6962, section 2.1.2."""
    if m == len(leaves):
        return [] if known else [merkle(leaves)]
    k = 1 << (len(leaves) - 1).bit_length() - 1
    if m <= k:
        return subproof(m, leaves[:k], known) + [merkle(leaves[k:])]
    return subproof(m - k, leaves[k:], False) + [merkle(leaves[:k])]


def merkle(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << (len(leaves) - 1).bit_length() - 1
    return sha(b'\1' + merkle(leaves[:k]) + merkle(leaves[k:]))


def line_result(key, lines, checkpoint, now, accept_bad):
    """The line of one key in a response, or the code that refuses it."""
    found = [line for line in lines if split(line)[:2] == key[:2]]
    if len(found) != 1:
        return None, 'ADD_CHECKPOINT_RESPONSE'
    payload = split(found[0])[2]
    stamp = int.from_bytes(payload[:8], 'big')
    if stamp == 0:
        return None, 'CHECKPOINT_TIMESTAMP_ZERO'
    if stamp > now + skew:
        return None, 'ADD_CHECKPOINT_RESPONSE_TIME'
    if not accept_bad and not ml_dsa_valid(key, checkpoint, payload):
        return None, 'ADD_CHECKPOINT_SIGNATURE'
    return found[0], None


def needed(name, groups, costs):
    """The cost and the witnesses of the cheapest set that satisfies one name of the policy, or None."""
    if name not in groups:
        return (costs[name], [name]) if name in costs else None
    threshold, members = groups[name]
    parts = [part for part in (needed(member, groups, costs) for member in members) if part]
    # The first combination in the order of the group is used if the costs are equal.
    return min(((tuple(map(sum, zip(*(cost for cost, _ in chosen)))), [item for _, items in chosen for item in items])
                for chosen in itertools.combinations(parts, threshold)), key=lambda part: part[0], default=None)


def choose(order, sizes, counting, policy, lines, octets, rule=None):
    """The witnesses of `order` whose new lines are added."""
    _, witnesses, groups, quorum = policy
    eligible = {name for name, key in witnesses.items() if shared.can_count(policy, key)}
    ranked = sorted(order, key=lambda name: name not in eligible)
    enough = lambda names: shared.quorum_met(policy, names)

    def fill(chosen):
        for name in ranked:
            if name not in chosen and len(chosen) < lines and sum(sizes[item] for item in [*chosen, name]) <= octets:
                chosen = [*chosen, name]
        return chosen

    plain = fill([])
    if rule == 'policy order only' or enough({*plain, *counting}) or not enough({*order, *counting}):
        return plain
    for fewest_lines in (True,) if rule == 'only the fewest lines' else (False,) if rule == 'only the fewest bytes' else (True, False):
        cost = lambda size: (1, size) if fewest_lines else (size, 1)
        old = cost(max(sizes.values())) if rule == 'a line in the checkpoint has a cost' else (0, 0)
        costs = {**{name: cost(sizes[name]) for name in order}, **dict.fromkeys(counting, old)}
        first = [name for name in needed(quorum, groups, {name: cost for name, cost in costs.items() if name in eligible})[1] if name in order]
        if len(first) <= lines and sum(sizes[name] for name in first) <= octets:
            return fill(first)
    return plain


def derive(case, group_by_name=False, start_time=False, whole_response=False, arrival_order=False, accept_bad=False,
           accept_listed=False, no_space_limit=False, trust_size=False, change=None, *, count_ml_dsa_44=None):
    origin, size, tree = checkpoints[case['checkpoint']]
    body = f'{origin}\n{size}\n{b64(tree)}\n'
    fill = case.get('fill', {'count': 0})
    filler = [f"\u2014 filler.example/{index}{'x' * (fill.get('pad', 0) if index == fill['count'] - 1 else 0)} {b64(bytes([index + 1]) * (fill.get('bytes', 5) if index == fill['count'] - 1 else 5))}\n"
              for index in range(fill['count'])]
    rows = [texts[name] for name in case['lines']] + filler
    note = f"{body}\n{''.join(rows)}"
    later = start if start_time else case.get('later', start)

    # Replace each address by a name that keeps its path, and remember the octets that are not UTF-8.
    lines = [re.sub(r'<url:([a-z0-9]+)>', r'http://\1.invalid', line) for line in case['policy']]
    lines = [re.sub(r'<octet:([0-9a-f]{2})>', lambda match: chr(int(match[1], 16)), line) for line in lines]
    lines = [re.sub(r'<([a-z0-9-]+)>', lambda match: vkeys[match[1]], line) for line in lines]
    legacy = count_for(case) if count_ml_dsa_44 is None else count_ml_dsa_44
    policy = shared.parse_policy(('\n'.join(lines) + '\n').encode('latin-1'), count_ml_dsa_44=legacy)
    logs, witnesses = policy[0], policy[1]
    requests, tile_reads = {server: [] for server in case['replies']}, []
    refused = lambda code: {'expected': code, 'requests': requests, 'tileReads': tile_reads}
    identities = {split(row)[:2] for row in rows}
    keep = case.get('keepLines', False)
    if not accept_listed and not keep and identities & {key[:2] for key in witnesses.values()}:
        return refused('WITNESS_COLLECT_LISTED_LINE')
    try:
        shared.check_note(note, policy, {'at': start, 'maxFutureSkew': skew})
    except shared.Refused as error:
        return refused(str(error))
    signed = [row for log in logs for row in rows if split(row)[:2] == log[:2]]

    # The lines of listed witnesses in the note, and those of them that are not asked again.
    present = {name: row for name, key in witnesses.items() for row in rows if keep and split(row)[:2] == key[:2]}
    kept = {name for name, row in present.items() if int.from_bytes(split(row)[2][:8], 'big') <= start + skew or change == 'a future line is kept'}
    if change == 'every witness is asked':
        kept = set()
    groups, reports = {}, {name: {'name': name.decode('latin-1')} for name in witnesses}
    for line in lines:
        words = line.split()
        if words[0] != 'witness':
            continue
        name = words[1].encode('latin-1')
        if name in kept:
            reports[name]['result'] = 'KEPT'
            continue
        if len(words) == 3:
            reports[name]['result'] = 'WITNESS_NO_URL'
            continue
        match = re.fullmatch(r'http://([a-z0-9]+)\.invalid(/[\x21-\x7e]*)?', words[3])
        if not match:
            reports[name]['result'] = 'WITNESS_URL'
            continue
        target = (match[1], (match[2] or '').rstrip('/'), witnesses[name][0] if group_by_name else None)
        groups.setdefault(target, []).append(name)

    def arrival(server):
        earlier = case['replies'][server][-1].get('after')
        return arrival(earlier) + 1 if earlier else 0

    received = {}
    for (server, _, _), members in groups.items():
        def ask(old, proof):
            """Returns ('lines', rows), ('conflict', size) or ('error', fields)."""
            replies = case['replies'][server]
            reply = replies[min(len(requests[server]), len(replies) - 1)]
            requests[server].append(digest(f"old {old}\n{''.join(b64(item) + chr(10) for item in proof)}\n{body}\n{''.join(signed)}"))
            if reply.get('silent'):
                return 'error', {'result': 'WITNESS_ABORTED'}
            if reply.get('close'):
                return 'error', {'result': 'WITNESS_NETWORK'}
            if reply['status'] == 409:
                if reply.get('type', 'text/x.tlog.size') != 'text/x.tlog.size':
                    return 'error', {'result': 'ADD_CHECKPOINT_CONFLICT_BODY'}
                return 'conflict', int(reply['body'])
            if reply['status'] != 200:
                return 'error', {'result': 'ADD_CHECKPOINT_HTTP_STATUS', 'status': reply['status']}
            if reply.get('length', 0) > 65536:
                return 'error', {'result': 'ADD_CHECKPOINT_HTTP_BODY_LIMIT'}
            return 'lines', [texts[name] for name in reply['lines']]

        if case.get('abort') == 'start':
            kind, value = 'error', {'result': 'WITNESS_ABORTED'}
        else:
            kind, value = ask(0, [])
        old, limit = 0, 2 if change == 'two requests' else case.get('attempts', 4)
        while kind == 'conflict':
            recorded, asked = value, len(requests[server])
            fault = ('WITNESS_SIZE_ZERO' if asked == 1 and recorded == 0
                     else 'WITNESS_AHEAD' if recorded > size and not trust_size
                     else 'WITNESS_CONFLICT' if asked == limit or recorded <= old and change != 'a size that does not grow is asked again' else None)
            if fault:
                kind, value = 'error', {'result': fault, 'latestSize': str(recorded)}
                break
            if old == 0 or change != 'the first reported size is kept':
                old = recorded
            proof, tile = [], f'tile/0/000.p/{size}'
            if 0 < old < size:
                if tile not in tile_reads:
                    tile_reads.append(tile)
                problem = {'fails': 'WITNESS_TILE', 'open': 'WITNESS_ABORTED', 'other': 'TLOG_TILES_ROOT'}.get(case.get('tile'))
                if problem:
                    kind, value = 'error', {'result': problem}
                    break
                proof = subproof(old, leaf[:size])
            kind, value = ask(old, proof)
        if kind == 'error':
            for name in members:
                reports[name].update(value)
            continue
        results = {name: line_result(witnesses[name], value, case['checkpoint'], later, accept_bad) for name in members}
        if whole_response and any(code for _, code in results.values()):
            results = {name: (None, code or 'ADD_CHECKPOINT_RESPONSE') for name, (_, code) in results.items()}
        for name, (line, code) in results.items():
            if code:
                reports[name]['result'] = code
            else:
                received[name] = (line, arrival(server))

    order = [name for name in witnesses if name in received]
    if arrival_order:
        order.sort(key=lambda name: received[name][1])
    replaced = [name for name in order if name in present and change != 'a new line is always appended']
    for name in replaced:
        rows[rows.index(present[name])] = present[name] = received[name][0]
    order = [name for name in order if name not in replaced]
    counting = {name for name, row in present.items() if int.from_bytes(split(row)[2][:8], 'big') <= later + skew}
    space = (10 ** 9, 10 ** 9) if no_space_limit else (64 - len(rows), 1048576 - len(note.encode()))
    added = choose(order, {name: len(received[name][0].encode()) for name in order}, counting, policy, *space, change)
    for name in received:
        reports[name]['result'] = 'ADDED' if name in replaced or name in added else 'WITNESS_NO_SPACE'
    rows += [received[name][0] for name in order if name in added]
    note = f"{body}\n{''.join(rows)}"
    try:
        code, counted, _, _ = shared.check_note(note, policy, {'at': later, 'maxFutureSkew': skew})
    except shared.Refused as error:
        return refused(str(error))
    return {'expected': 'QUORUM_MET' if code == 'VALID' else 'QUORUM_NOT_MET', 'requests': requests, 'tileReads': tile_reads,
            'noteSha256': digest(note), 'counted': [item['name'] for item in counted] if code == 'VALID' else None,
            'witnesses': list(reports.values())}


FIELDS = ('expected', 'requests', 'tileReads', 'noteSha256', 'counted', 'witnesses')
stored_result = lambda case: {field: case[field] for field in FIELDS if field in case}
short = lambda case: case['id'].removeprefix('witness-collect-')
if __name__ == '__main__':
    assert len(vector['cases']) == len({case['id'] for case in vector['cases']}) == 44
    for case in vector['cases']:
        outcome = derive(case)
        assert outcome == stored_result(case), (case['id'], outcome, stored_result(case))

    changed = lambda **rule: {short(case) for case in vector['cases'] if derive(case, **rule) != stored_result(case)}
    controls = {
        'one request for each key name': (changed(group_by_name=True), {'two-names-at-one-url', 'two-spellings-of-one-url', 'damaged-line-beside-valid-line'}),
        'the start time for every response': (changed(start_time=True), {'witness-signs-after-the-clock-advanced'}),
        'a bad line drops the response': (changed(whole_response=True), {'damaged-line-beside-valid-line'}),
        'lines in the order of arrival': (changed(arrival_order=True), {'second-witness-answers-first'}),
        'a damaged line is added': (changed(accept_bad=True), {'damaged-line-beside-valid-line'}),
        'a listed line in the checkpoint is accepted': (changed(accept_listed=True), {'listed-witness-line-in-checkpoint', 'damaged-listed-line-in-checkpoint'}),
        'no limit of lines and bytes': (changed(no_space_limit=True), {'one-free-line', 'second-line-over-byte-limit'}),
        'a size ahead of the checkpoint is retried': (changed(trust_size=True), {'recorded-size-ahead'}),
    }
    for control, (actual, expected) in controls.items():
        assert actual == expected, (control, sorted(actual))
    print('witness collect vectors verified: 44 cases;', '; '.join(f'{control}: {len(actual)} changed' for control, (actual, _) in controls.items()))
