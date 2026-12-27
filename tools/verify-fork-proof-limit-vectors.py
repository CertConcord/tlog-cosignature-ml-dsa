#!/usr/bin/env python3
"""Independently check vectors/fork-proof-limit.json.

Derives the longest consistency proof of a tree with at most 2^64 - 1 leaves, computes the roots
and proofs of the large trees, verifies each signature, and derives the result of each call with a
small model of its own. The red controls move the limit by one in both directions, leave out one
check of the evidence, and compare the key ID at one place not at all or without its last byte.
"""

import base64
import functools
import hashlib
import importlib.util
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
raw_file = (root / 'vectors/fork-proof-limit.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
(source_path, source_hash), = vector['sourceVectors'].items()
source_bytes = (root / source_path).read_bytes()
assert hashlib.sha256(source_bytes).hexdigest() == source_hash
source = json.loads(source_bytes)
PREFIX, AT, SKEW, LARGEST = 'fork-proof-limit-', vector['at'], 30, 2**64 - 1
sha = lambda data: hashlib.sha256(data).digest()
join = lambda left, right: sha(b'\1' + left + right)
Refused, need = shared.Refused, shared.need
checkpoints = vector['checkpoints']


# Trees and proofs of RFC 6962 Section 2.1.
def split(count):
    return 1 << (count - 1).bit_length() - 1


@functools.lru_cache(None)
def equal_root(count):
    """The root of a tree whose entries are all the same."""
    if count == 1:
        return sha(b'\0' + vector['entryAscii'].encode())
    return join(equal_root(split(count)), equal_root(count - split(count)))


def proof_of(count, old, known=True):
    """SUBPROOF for a tree whose entries are all the same."""
    if old == count:
        return [] if known else [equal_root(count)]
    k = split(count)
    return [*proof_of(k, old, known), equal_root(count - k)] if old <= k else [*proof_of(count - k, old - k, False), equal_root(k)]


@functools.lru_cache(None)
def longest(count, known=True):
    """The most hashes that SUBPROOF gives for a tree of this size and any smaller size but zero."""
    k = split(count)
    lengths = [0 if known else 1]
    if k > 1:
        lengths.append(longest(k, known))
    if count - k > 1:
        lengths.append(longest(count - k, False))
    return max(lengths) + 1


for size in range(2, 200):
    assert longest(size) == max(len(proof_of(size, old)) for old in range(1, size)) <= (size - 1).bit_length() + 1
LIMIT = (LARGEST - 1).bit_length() + 1
assert longest(LARGEST) == LIMIT == 65 and longest(2**63) == 64


def holds(m, n, first, second, proof):
    """RFC 9162 Section 2.1.4.2 for 0 < m < n."""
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


def small_root(entries):
    level = [sha(b'\0' + entry.encode()) for entry in entries]
    assert len(level) in (1, 2)
    return level[0] if len(level) == 1 else join(*level)


for label, item in checkpoints.items():
    if 'entries' in item:
        assert (str(len(item['entries'])), small_root(item['entries']).hex()) == (item['size'], item['rootHex']), label
    elif label == 'one':
        assert (item['size'], item['rootHex']) == ('1', source['rootHex'])
    else:
        assert (equal_root(int(item['size'])).hex() == item['rootHex']) != label.startswith('fork-'), label
for label, item in vector['proofs'].items():
    big = next(name for name in ('2-63-plus-1', '2-64-minus-1', '2-63') if label.startswith(name + '-') and 'fork-' + label[len(name) + 1:] in checkpoints)
    size, old = int(checkpoints[big]['size']), int(checkpoints['fork-' + label[len(big) + 1:]]['size'])
    proof = proof_of(size, old)
    assert item == {'computedRootHex': equal_root(old).hex(), 'proof': [value.hex() for value in proof]}, label
    assert holds(old, size, equal_root(old), equal_root(size), proof)

# Keys, lines and stored signatures. A key is (name, key ID, algorithm, raw key).
texts, verifier_keys = {**source['lines'], **vector['lines']}, {**source['vkeys'], **vector['verifierKeys']}
assert len(texts) == len(source['lines']) + len(vector['lines'])
known = {text: label for label, text in texts.items()}


@functools.lru_cache(None)
def key_of(label):
    return shared.verifier_key(verifier_keys[label].encode(), 'log' if label.startswith('log') else 'witness')


for label, item in vector['keys'].items():
    name, _, algorithm, raw = key_of(label)
    assert (name, algorithm, shared.SPKI87 + raw) == (item['name'], item['algorithm'], bytes.fromhex(item['spkiHex'])), label
for one, other in (('log', 'log-near'), ('near-a', 'near-b')):
    (name, first_id, _, _), (other_name, second_id, _, _) = key_of(one), key_of(other)
    assert name == other_name and first_id[:3] == second_id[:3] and first_id[3] != second_id[3]


def message(name, origin, size, node, time):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name.encode() + time.to_bytes(8, 'big') + bytes([len(origin)]) + origin.encode()
            + bytes(8) + size.to_bytes(8, 'big') + node)


used = set()


def stored(label, checkpoint, time):
    """The one stored signature of a key over a checkpoint. It is genuine."""
    text = message(key_of(label)[0], checkpoint['origin'], checkpoint['size'], checkpoint['root'], time)
    found, = (item for item in vector['signatures'] if (item['key'], item['inputSha256']) == (label, sha(text).hex()))
    shared.ml_dsa_87.verify(key_of(label)[3], text, shared.strict_base64(found['base64']))
    used.add((label, found['inputSha256']))


verified = {}


def signs(key, checkpoint, payload):
    """Whether the key signed this origin, size and root, at any time but zero."""
    if key[2] == 'ed25519':
        return len(payload) == 64 and shared.ed25519.verify(key[3], checkpoint['body'].encode(), payload)
    place = (key, checkpoint['origin'], checkpoint['size'], checkpoint['root'], payload)
    if place not in verified:
        verified[place] = payload[:8] != bytes(8) and shared.ml_dsa_verifies(key, *place[1:])
    return verified[place]


in_time = lambda key, payload: key[2] == 'ed25519' or int.from_bytes(payload[:8], 'big') <= AT + SKEW
flip = lambda data, index: data[:index] + bytes([data[index] ^ 1]) + data[index + 1:]


def line_of(value):
    value = {'line': value} if isinstance(value, str) else value
    assert value.keys() <= {'line', 'idByte', 'broken'}
    dash, name, encoded = texts[value['line']][:-1].split(' ')
    data = base64.b64decode(encoded)
    if value.get('broken'):
        data = flip(data, len(data) - 1)
    if 'idByte' in value:
        data = flip(data, value['idByte'])
    return f'{dash} {name} {base64.b64encode(data).decode()}\n'


def split_line(text):
    _, name, encoded = text[:-1].split(' ')
    data = shared.strict_base64(encoded)
    return name, data[:4], data[4:], text


def note_of(item):
    checkpoint = checkpoints[item['checkpoint']]
    return f'{checkpoint["origin"]}\n{checkpoint["size"]}\n{base64.b64encode(bytes.fromhex(checkpoint["rootHex"])).decode()}\n\n' + ''.join(map(line_of, item['lines']))


labels = lambda lines: [known.get(line, f'other {line.split(" ")[1]}') for line in lines]

# Each place that compares two key IDs.
PLACES = ['response line', 'log line', 'previous witness key', 'followed log line', 'candidate key', 'previous request key', 'monitor line', 'subtree line', 'previous log key',
          'verifier key', 'policy line', 'published line', 'asserted line', 'request line ml-dsa-44', 'request line ml-dsa-87', 'asked line', 'kept line', 'fault line', 'restored line',
          'note lines', 'policy keys', 'listed signature']


class Model:
    def __init__(self, limit=LIMIT, skip=None, place=None, way=None):
        self.limit, self.skip, self.place, self.way = limit, skip, place, way

    def same(self, place, a, b):
        assert place in PLACES
        if place == self.place:
            return self.way == 'removed' or a[:3] == b[:3]
        return a == b

    def lines_for(self, place, lines, key):
        return [line for line in lines if line[0] == key[0] and self.same(place, line[1], key[1])]

    def parse(self, text):
        head, _, tail = text.partition('\n\n')
        origin, size, node = head.split('\n')
        lines = [split_line(line + '\n') for line in tail[:-1].split('\n')]
        for index, line in enumerate(lines):
            need(not self.lines_for('note lines', lines[:index], line), 'CHECKPOINT_SIGNATURES')
        return {'origin': origin, 'size': int(size), 'root': shared.strict_base64(node), 'body': head + '\n', 'lines': lines, 'text': text}

    def policy(self, lines):
        filled = [re.sub('<([a-z0-9-]+)>', lambda match: verifier_keys[match[1]], line.replace('<url>', 'http://127.0.0.1')) for line in lines]
        policy = shared.parse_policy(''.join(line + '\n' for line in filled).encode())
        keys = list(policy[1].values())
        for index, key in enumerate(keys):
            need(not self.lines_for('policy keys', keys[:index], key), 'TLOG_POLICY_KEYS')
        return policy

    def log_lines(self, checkpoint, keys):
        lines = [(key, line) for key in keys for line in self.lines_for('log line', checkpoint['lines'], key)]
        return [line for _, line in lines] if all(signs(key, checkpoint, line[2]) and in_time(key, line[2]) for key, line in lines) else []

    def check(self, checkpoint, policy):
        logs, witnesses, groups, quorum = policy
        signed = [key for key in logs if self.log_lines(checkpoint, [key])]
        counted = set()
        for name, key in witnesses.items():
            for line in self.lines_for('policy line', checkpoint['lines'], key)[:1]:
                need(signs(key, checkpoint, line[2]), 'TLOG_POLICY_WITNESS_SIGNATURE')
                if in_time(key, line[2]):
                    counted.add(name)
        need(signed, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED')
        return quorum == b'none' or shared.witnessed(quorum, groups, counted), len(signed), len(counted)

    def followed(self, item, policy):
        checkpoint = self.parse(note_of(item))
        need(any(key[0] == checkpoint['origin'] and signs(key, checkpoint, line[2]) for key in policy[0]
                 for line in self.lines_for('followed log line', checkpoint['lines'], key)), 'CHECKPOINT_FOLLOW_LOG_SIGNATURE')
        return checkpoint

    # Evidence of a fork.
    def evidence(self, a, b, computed, proof):
        small, large = sorted([a, b], key=lambda checkpoint: checkpoint['size'])
        need(len(proof) <= self.limit, 'CHECKPOINT_FOLLOW_EVIDENCE')
        if a['size'] == b['size']:
            need(a['root'] != b['root'] and computed is None and not proof, 'CHECKPOINT_FOLLOW_EVIDENCE')
            return
        need(self.skip == 'root' or computed != small['root'], 'CHECKPOINT_FOLLOW_EVIDENCE')
        need(self.skip == 'proof' or holds(small['size'], large['size'], computed, large['root'], proof), 'CHECKPOINT_FOLLOW_EVIDENCE')

    def faults(self, a, b, policy, computed=None, proof=()):
        self.evidence(a, b, computed, proof)
        found = []
        for key in policy[1].values():
            lines = [self.lines_for('fault line', checkpoint['lines'], key) for checkpoint in (a, b)]
            if all(lines):
                need(all(signs(key, checkpoint, line[0][2]) for checkpoint, line in zip((a, b), lines)), 'WITNESS_FAULTS_SIGNATURE')
                found.append(['INCONSISTENT_TREES'])
        return found

    def fork(self, item):
        policy = self.policy(item['policy'])
        smaller, larger = (self.followed(item[name], policy) for name in ('smaller', 'larger'))
        assert self.check(smaller, policy)[0] and self.check(larger, policy)[0] and larger['root'] == equal_root(larger['size'])
        computed = equal_root(smaller['size'])
        if computed == smaller['root']:
            return {'expected': {'compare': 'NEWER', 'views': 'CONSISTENT', 'witness-restore': 'BEHIND'}[item['producer']]}
        proof = proof_of(larger['size'], smaller['size'])
        named, = (label for label, value in vector['proofs'].items() if value == {'computedRootHex': computed.hex(), 'proof': [data.hex() for data in proof]})

        def attempt(run, result):
            try:
                return run() or result
            except Refused as refused:
                return str(refused)
        return {'expected': 'INCONSISTENT', 'evidenceOf': named, 'hashes': len(proof),
                'readEvidence': attempt(lambda: need(len(proof) <= self.limit, 'CHECKPOINT_FOLLOW_EVIDENCE'), 'RETURNED'),
                'verifyInconsistency': attempt(lambda: self.evidence(smaller, larger, computed, proof), 'HOLDS'),
                'witnessFaults': attempt(lambda: self.faults(smaller, larger, policy, computed, proof), None)}

    def given_evidence(self, item):
        given, edit = vector['proofs'][item['proofOf']], item.get('edit', {})
        proof = [bytes.fromhex(text) for text in given['proof']]
        if edit.get('addCopy'):
            proof.append(proof[-1])
        if 'drop' in edit:
            del proof[edit['drop']]
        if 'change' in edit:
            proof[edit['change']] = flip(proof[edit['change']], 31)
        # A proof that is too long is refused before an element of it is read.
        result = {'elementReads': 0 if item['call'] == 'readEvidence' or len(proof) > self.limit else len(proof)}
        try:
            if item['call'] == 'readEvidence':
                need(len(proof) <= self.limit, 'CHECKPOINT_FOLLOW_EVIDENCE')
                return {'expected': 'RETURNED', **result}
            policy = self.policy(item['policy'])
            a, b = (self.followed(item[name], policy) for name in ('stored', 'received'))
            if item['call'] == 'witnessFaults':
                return {'expected': 'DONE', 'faults': self.faults(a, b, policy, bytes.fromhex(given['computedRootHex']), proof), **result}
            self.evidence(a, b, bytes.fromhex(given['computedRootHex']), proof)
            return {'expected': 'HOLDS', **result}
        except Refused as refused:
            return {'expected': str(refused), **result}

    readEvidence = verifyInconsistency = witnessFaults = given_evidence

    def witnessFaultsOfNotes(self, item):
        policy = self.policy(item['policy'])
        return {'expected': 'DONE', 'faults': self.faults(*(self.parse(note_of(item[name])) for name in ('stored', 'received')), policy)}

    def compareCheckpoints(self, item):
        policy = self.policy(item['policy'])
        a, b = (self.followed(item[name], policy) for name in ('stored', 'received'))
        assert (a['size'], a['root']) == (b['size'], b['root'])
        return {'expected': 'SAME'}

    # The witness.
    def commitAddCheckpoint(self, item):
        assert self.log_lines(self.parse(note_of(item)), [key_of(item['logKey'])])
        # The stored origin is an object, so it is not the origin of the note.
        (record,) = item['reads']
        assert record['originForm'] in ('object', 'array')
        return {'expected': 'ADD_CHECKPOINT_STORE', 'signerCalls': 0}

    def processAddCheckpoint(self, item):
        assert not self.place or self.place == 'log line'
        if not self.log_lines(self.parse(note_of(item)), [key_of(item['logKey'])]):
            return {'expected': 'HTTP_403', 'signerCalls': 0}
        return {'expected': 'HTTP_200', 'signerCalls': 1}

    def addWithPreviousKey(self, item):
        checkpoint, keys = self.parse(note_of(item)), [item['witness'], item['previous']]
        if self.same('previous witness key', *(key_of(label)[1] for label in keys)):
            return {'expected': 'ADD_CHECKPOINT_POLICY', 'signerCalls': 0}
        assert self.log_lines(checkpoint, [key_of(item['logKey'])])
        for label in keys:
            stored(label, checkpoint, AT)
        return {'expected': 'HTTP_200', 'lines': len(keys), 'signerCalls': len(keys)}

    def signSubtreeWithPreviousKey(self, item):
        checkpoint = self.parse(note_of(item))
        (line,) = checkpoint['lines']
        label = item['previous'] if self.same('previous request key', line[1], key_of(item['previous'])[1]) else item['witness']
        if not signs(key_of(label), checkpoint, line[2]):
            return {'expected': 'HTTP_403', 'signer': None}
        stored(label, checkpoint, 0)
        return {'expected': 'HTTP_200', 'signer': label}

    def verifySubtreeRequest(self, item):
        checkpoint, key = self.parse(note_of(item)), key_of(item['witness'])
        need(self.lines_for('request line ' + key[2], checkpoint['lines'], key), 'SUBTREE_WITNESS_KEY')
        assert signs(key, checkpoint, checkpoint['lines'][0][2])
        return {'expected': 'VALID'}

    def selectMlDsa87Key(self, item):
        own = key_of('witness')[1]
        need(self.same('candidate key', own, flip(own, item['idByte'])), 'NOTE_KEY_UNKNOWN')
        return {'expected': 'SELECTED'}

    # The clients of a witness.
    def response(self, lines, checkpoint, key):
        own = self.lines_for('response line', list(map(split_line, lines)), key)
        need(len(own) == 1, 'ADD_CHECKPOINT_RESPONSE')
        need(signs(key, checkpoint, own[0][2]), 'ADD_CHECKPOINT_SIGNATURE')
        assert in_time(key, own[0][2])
        return own[0][3]

    def postAddCheckpoint(self, item):
        key = key_of(item.get('witness', 'witness'))
        lines, checkpoint = list(map(line_of, item['reply'])), self.parse(note_of(item))
        if self.skip == 'second line':
            lines = lines[:1] if all(split_line(line)[:2] == key[:2] for line in lines) else lines
        self.response(lines, checkpoint, key)
        return {'expected': 'HTTP_200'}

    def collectWitnessLines(self, item):
        checkpoint, policy = self.parse(note_of(item)), self.policy(item['policy'])
        (_, key), = policy[1].items()
        own = self.lines_for('kept line' if item.get('keepLines') else 'asked line', checkpoint['lines'], key)
        need(item.get('keepLines') or not own, 'WITNESS_COLLECT_LISTED_LINE')
        assert self.log_lines(checkpoint, policy[0])
        lines, result = [line[3] for line in checkpoint['lines']], 'KEPT'
        if not own:
            try:
                lines.append(self.response(list(map(line_of, item['reply'])), checkpoint, key))
                result = 'ADDED'
            except Refused as refused:
                result = str(refused)
        met = self.check(self.parse(checkpoint['body'] + '\n' + ''.join(lines)), policy)[0]
        return {'expected': 'QUORUM_MET' if met else 'QUORUM_NOT_MET', 'noteLines': labels(lines), 'witnesses': [result]}

    def getMonitorCheckpoint(self, item):
        checkpoint, key = self.parse(note_of(item)), key_of(item['witness'])
        assert self.log_lines(checkpoint, [key_of(item['logKey'])])
        own = self.lines_for('monitor line', checkpoint['lines'], key)
        need(len(own) == 1 and signs(key, checkpoint, own[0][2]), 'MONITOR_WITNESS_SIGNATURE')
        return {'expected': 'HTTP_200'}

    def collectSubtreeSignatures(self, item):
        checkpoint, policy = self.parse(note_of(item)), self.policy(item['policy'])
        assert self.log_lines(checkpoint, policy[0])
        return {'expected': 'DONE', 'witnesses': ['LINE' if self.lines_for('subtree line', checkpoint['lines'], key) else 'WITNESS_NO_LINE' for key in policy[1].values()]}

    def verifySubtreeSignatures(self, item):
        checkpoint, own = checkpoints[item['checkpoint']], key_of('witness')
        stored('witness', {'origin': checkpoint['origin'], 'size': 1, 'root': bytes.fromhex(checkpoint['rootHex'])}, 0)
        listed = [any(self.lines_for('listed signature', [key], (own[0], identifier)) for key in self.policy(item['policy'])[1].values()) for identifier in (own[1], flip(own[1], item['idByte']))]
        need(sum(listed) < 2, 'SUBTREE_SIGNATURES_REPEATED')
        return {'expected': 'VALID', 'signatures': listed.count(True), 'notListed': listed.count(False)}

    def verifyCheckpointPolicy(self, item):
        met, logs, witnesses = self.check(self.parse(note_of(item)), self.policy(item['policy']))
        need(met, 'TLOG_POLICY_QUORUM_NOT_MET')
        return {'expected': 'VALID', 'logs': logs, 'witnesses': witnesses}

    def parseVerifierKey(self, item):
        own = key_of(item['key'])[1]
        need(self.same('verifier key', own, flip(own, item['idByte'])), 'VERIFIER_KEY_ID')
        return {'expected': 'VALID'}

    def parseCheckpointEnvelope(self, item):
        return {'expected': 'VALID', 'size': str(self.parse(note_of(item))['size'])}

    def assertCheckpointLogSignature(self, item):
        name, identifier, _, _ = split_line(line_of(item['asked']))
        need(self.lines_for('asserted line', self.parse(note_of(item))['lines'], (name, identifier)), 'CHECKPOINT_LOG_SIGNATURE_REQUIRED')
        return {'expected': 'PRESENT'}

    def checkWitnessState(self, item):
        key = key_of('witness')
        for checkpoint in (self.parse(note_of(note)) for note in item['notes']):
            if not any(signs(key, checkpoint, line[2]) for line in self.lines_for('restored line', checkpoint['lines'], key)):
                return {'expected': 'WITNESS_RESTORE_NOTE', 'fault': 'MONITOR_WITNESS_SIGNATURE'}
        return {'expected': 'BEHIND'}

    # The log.
    def appendWithPreviousKey(self, item):
        keys = [item['logKey'], item['previous']]
        need(not self.same('previous log key', *(key_of(label)[1] for label in keys)), 'TLOG_COMMIT_SETTINGS')
        entries = [*checkpoints[item['checkpoint']]['entries'], *item['entries']]
        for label in keys:
            stored(label, {'origin': key_of(label)[0], 'size': len(entries), 'root': small_root(entries)}, AT)
        return {'expected': 'DONE', 'size': str(len(entries)), 'published': True, 'lines': len(keys)}

    def publishCheckpoint(self, item):
        policy = self.policy(item['policy'])
        current, following = (self.parse(note_of(item[name])) for name in ('stored', 'next'))
        assert current['body'] == following['body'] and self.check(current, policy)[0]
        keys = [*policy[0], *policy[1].values()]
        own = lambda checkpoint, key: self.lines_for('published line', checkpoint['lines'], key)
        # A line of a listed key is there once. Here the stored one stays.
        listed = [[*own(current, key), *own(following, key)][0] for key in keys]
        others = [line for checkpoint in (following, current) for line in checkpoint['lines'] if not any(line in own(checkpoint, key) for key in keys)]
        lines = [line[3] for line in [*listed, *others]]
        return {'expected': 'PUBLISHED', 'quorumMet': self.check(self.parse(current['body'] + '\n' + ''.join(lines)), policy)[0], 'noteLines': labels(lines)}

    def run(self, item):
        try:
            return getattr(self, item['call'])(item)
        except Refused as refused:
            return {'expected': str(refused)}


cases = {case['id'].removeprefix(PREFIX): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) and all(case['id'].startswith(PREFIX) for case in vector['cases'])
given = {label: {'expected': case['expected'], **case.get('details', {})} for label, case in cases.items()}
model = Model()
for label, case in cases.items():
    result = model.run(case['input'])
    assert result == given[label], (label, result, given[label])
assert used == {(item['key'], item['inputSha256']) for item in vector['signatures']}


def changed(**rule):
    found, other = set(), Model(**rule)
    for label, case in cases.items():
        try:
            result = other.run(case['input'])
        except (AssertionError, ValueError):
            # The changed rule leads out of the model. This is not counted as a change.
            continue
        if result != given[label]:
            found.add(label)
    return found


def hashes(case):
    item = case['input']
    edit = item.get('edit', {})
    count = case.get('details', {}).get('hashes', 0) if 'proofOf' not in item else len(vector['proofs'][item['proofOf']]['proof'])
    return count + edit.get('addCopy', False) - ('drop' in edit)


with_hashes = lambda count: {label for label, case in cases.items() if hashes(case) == count}
assert changed(limit=LIMIT - 1) == with_hashes(65) and changed(limit=LIMIT + 1) == with_hashes(66)
assert (len(with_hashes(65)), len(with_hashes(66))) == (51, 6)
called = lambda *names: {f'{call}-{name}' for call in ('verifyInconsistency', 'witnessFaults') for name in names}
assert changed(skip='root') == called('2-63-plus-1-no-fork')
assert changed(skip='proof') == called('2-63-one-more-hash', *(f'2-63-plus-1-{name}' for name in ('without-the-first', 'without-the-last', 'first-changed', 'middle-changed', 'last-changed')))
assert changed(skip='second line') == {'response-own-line-twice', 'response-two-valid-lines'}
for place in PLACES:
    for way in ('removed', 'short'):
        assert changed(place=place, way=way), (place, way)
print(f'{len(cases)} cases, {len(vector["proofs"])} proofs, {len(vector["lines"])} lines, {len(vector["signatures"])} signatures, {5 + 2 * len(PLACES)} red controls')
