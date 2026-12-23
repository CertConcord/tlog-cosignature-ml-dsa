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
import re
from pathlib import Path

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


def derive(case, group_by_name=False, start_time=False, whole_response=False, arrival_order=False, accept_bad=False,
           accept_listed=False, no_space_limit=False, trust_size=False):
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
    policy = shared.parse_policy(('\n'.join(lines) + '\n').encode('latin-1'))
    logs, witnesses = policy[0], policy[1]
    requests, tile_reads = {server: [] for server in case['replies']}, []
    refused = lambda code: {'expected': code, 'requests': requests, 'tileReads': tile_reads}
    identities = {split(row)[:2] for row in rows}
    if not accept_listed and identities & {key[:2] for key in witnesses.values()}:
        return refused('WITNESS_COLLECT_LISTED_LINE')
    try:
        shared.check_note(note, policy, {'at': start, 'maxFutureSkew': skew})
    except shared.Refused as error:
        return refused(str(error))
    signed = [row for log in logs for row in rows if split(row)[:2] == log[:2]]

    groups, reports = {}, {name: {'name': name.decode('latin-1')} for name in witnesses}
    for line in lines:
        words = line.split()
        if words[0] != 'witness':
            continue
        name = words[1].encode('latin-1')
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
        if kind == 'conflict':
            recorded = value
            if recorded == 0:
                kind, value = 'error', {'result': 'WITNESS_SIZE_ZERO', 'latestSize': '0'}
            elif recorded > size and not trust_size:
                kind, value = 'error', {'result': 'WITNESS_AHEAD', 'latestSize': str(recorded)}
            else:
                proof, problem = [], None
                if recorded < size:
                    if 'tile/0/000.p/2' not in tile_reads:
                        tile_reads.append('tile/0/000.p/2')
                    problem = {'fails': 'WITNESS_TILE', 'open': 'WITNESS_ABORTED', 'other': 'TLOG_TILES_ROOT'}.get(case.get('tile'))
                    proof = [leaf[1]]
                if problem:
                    kind, value = 'error', {'result': problem}
                else:
                    kind, value = ask(recorded, proof)
                    if kind == 'conflict':
                        kind, value = 'error', {'result': 'WITNESS_CONFLICT', 'latestSize': str(value)}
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
    count, length = len(rows), len(note.encode())
    for name in order:
        line = received[name][0]
        if not no_space_limit and (count == 64 or length + len(line.encode()) > 1048576):
            reports[name]['result'] = 'WITNESS_NO_SPACE'
            continue
        note, count, length = note + line, count + 1, length + len(line.encode())
        reports[name]['result'] = 'ADDED'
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
