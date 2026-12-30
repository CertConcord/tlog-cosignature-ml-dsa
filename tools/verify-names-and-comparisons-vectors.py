#!/usr/bin/env python3
"""Independently check vectors/names-and-comparisons.json.

Builds the notes from their parts, verifies the lines and stored signatures, and derives the
result of each call from the rules of the draft with a small model of its own. Each comparison
for equality and each limit of a number is one rule in the model. Red controls let a smaller and
a larger value pass each equality and move each limit by one in both directions. Each control
must change a case, except the ones listed in UNCHANGED with the reason.
"""

import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
raw_file = (root / 'vectors/names-and-comparisons.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
(source_path, source_hash), = vector['sourceVectors'].items()
source_bytes = (root / source_path).read_bytes()
assert hashlib.sha256(source_bytes).hexdigest() == source_hash
source = json.loads(source_bytes)
PREFIX, AT, TOP = 'names-and-comparisons-', vector['at'], 2**64 - 1
sha = lambda data: hashlib.sha256(data).digest()
join = lambda left, right: sha(b'\1' + left + right)
EMPTY = sha(b'')
Refused, need = shared.Refused, shared.need

# The keys, as (name, key ID, algorithm, raw key).
texts, verifier_keys = {**source['lines'], **vector['lines']}, {**source['vkeys'], **vector['verifierKeys']}
assert len(texts) == len(source['lines']) + len(vector['lines'])
known = {text: label for label, text in texts.items()}


def key_of(label):
    return shared.verifier_key(verifier_keys[label].encode(), 'log' if label.startswith('log') else 'witness')


for label, item in vector['keys'].items():
    name, _, algorithm, raw = key_of(label)
    assert (name, algorithm, shared.SPKI87 + raw) == (item['name'], item['algorithm'], bytes.fromhex(item['spkiHex'])), label
WITNESS = key_of('witness')


def tree_root(entries):
    """The root of at most four entries."""
    level = [sha(b'\0' + entry.encode()) for entry in entries]
    while len(level) > 1:
        level = [join(*level[i:i + 2]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0] if level else EMPTY


trees = {}
for label, item in vector['checkpoints'].items():
    if 'entries' in item:
        assert (len(item['entries']), tree_root(item['entries']).hex()) == (int(item['size']), item['rootHex']), label
        trees[item['rootHex']] = item['entries']
first = vector['checkpoints']['first']
assert vector['checkpoints']['wrong-empty'] == {'origin': first['origin'], 'size': '0', 'rootHex': first['rootHex']}
assert vector['checkpoints']['empty']['rootHex'] == EMPTY.hex() and vector['checkpoints']['one']['rootHex'] == source['rootHex']


def subtree_message(name, checkpoint, time):
    origin = checkpoint['origin'].encode()
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name.encode() + time.to_bytes(8, 'big') + bytes([len(origin)]) + origin
            + bytes(8) + int(checkpoint['size']).to_bytes(8, 'big') + bytes.fromhex(checkpoint['rootHex']))


used = set()


def stored(label, message):
    """The one stored signature of a key over a message. It is genuine."""
    found, = (item for item in vector['signatures'] if (item['key'], item['inputSha256']) == (label, sha(message).hex()))
    signature = shared.strict_base64(found['base64'])
    shared.ml_dsa_87.verify(key_of(label)[3], message, signature)
    used.add((label, found['inputSha256']))
    return signature


verified = {}


def signs(key, checkpoint, payload):
    """Whether the key signed this origin, size and root, at any time but zero."""
    if key[2] == 'ed25519':
        return len(payload) == 64 and shared.ed25519.verify(key[3], checkpoint['body'].encode(), payload)
    place = (key, checkpoint['origin'], checkpoint['size'], checkpoint['root'], payload)
    if place not in verified:
        verified[place] = payload[:8] != bytes(8) and shared.ml_dsa_verifies(key, *place[1:])
    return verified[place]


time_of = lambda payload: int.from_bytes(payload[:8], 'big')


def number_of(value):
    """A number that is too large for JSON is stored as text. Other values stay as they are."""
    return int(value['number']) if isinstance(value, dict) and 'number' in value else value


def line_of(value):
    value = {'line': value} if isinstance(value, str) else value
    if 'filler' in value:
        return f'\u2014 {value["filler"]} {base64.b64encode(bytes([1]) * value["octets"]).decode()}\n'
    dash, name, encoded = texts[value['line']][:-1].split(' ')
    data = bytearray(base64.b64decode(encoded))
    if value.get('broken'):
        data[-1] ^= 1
    text = base64.b64encode(data[:4 + value['octets']] if 'octets' in value else data).decode()
    if 'tail' in value:
        digits = text.rstrip('=')
        text = digits[:-1] + value['tail'] + text[len(digits):]
    return f'{dash} {value.get("name", name)} {text}\n'


def note_of(item):
    checkpoint = vector['checkpoints'][item['checkpoint']]
    node = item.get('rootText', base64.b64encode(bytes.fromhex(checkpoint['rootHex'])).decode())
    return f'{checkpoint["origin"]}\n{checkpoint["size"]}\n{node}\n{item.get("extension", "")}\n' + ''.join(map(line_of, item['lines']))


def labels(lines):
    return [known.get(line, f'other {line.split(" ")[1]}') for line in lines]


# Equalities. A control lets a value pass that is smaller or larger than the other one.
EQUALITIES = ['log line name', 'log origin', 'witness line name', 'response name', 'candidate name', 'asserted name', 'base64', 'pair origin', 'answer origin',
              'listed origin', 'record origin', 'note origin', 'proof header', 'signer octets', 'quorum name', 'fork size', 'repeat size', 'published size', 'file size']
# The largest accepted value, or the smallest one where the name ends in `least`.
LIMITS = {'attempts': 16, 'size': TOP, 'size least': 0, 'time least': 1, 'time': TOP, 'root bytes': 32, 'root bytes least': 32, 'clock least': 0, 'signing clock least': 1,
          'safe number': 2**53 - 1, 'skew least': 0, 'level least': 0, 'bundle octets': 65537, 'bundle octets least': 2, 'note octets': 1048576, 'needless hashes': 0, 'fork size least': 1}
UNCHANGED = {
    ('bundle octets least', -1): 'an entry has at least the two octets of its length',
    ('bundle octets', 1): 'the length of an entry has two octets, so no entry is longer',
    ('file size', '>='): 'no state is larger than the largest checkpoint and has its root',
    ('quorum name', '>='): 'the quorum-intersection vectors have the larger name',
    ('published size', '<='): 'a smaller checkpoint is not published in any case',
    ('safe number', -1): 'the time-limits vectors have the numbers next to 2^53',
}


class Model:
    def __init__(self, equality=None, limits=LIMITS):
        self.equality, self.limit = equality, limits

    def eq(self, rule, a, b):
        assert rule in EQUALITIES
        if self.equality and self.equality[0] == rule:
            return a <= b if self.equality[1] == '<=' else a >= b
        return a == b

    def within(self, rule, value):
        return self.limit.get(rule + ' least', value) <= value <= self.limit.get(rule, value)

    def number(self, value, rule):
        """A setting that must be a whole JavaScript number."""
        return isinstance(value, int) and self.within(rule, value) and self.within('safe number', value)

    def strict64(self, text, code):
        data = base64.b64decode(text)
        need(self.eq('base64', base64.b64encode(data).decode(), text), code)
        return data

    def parse(self, text):
        need(self.within('note octets', len(text.encode('utf-8', 'surrogatepass'))), 'CHECKPOINT_ENCODING')
        head, _, tail = text.partition('\n\n')
        origin, size, node, *extensions = head.split('\n')
        need(not any(0xd800 <= ord(char) < 0xe000 for line in extensions for char in line), 'CHECKPOINT_ENCODING')
        node, lines = self.strict64(node, 'SUBTREE_BASE64'), []
        for line in tail[:-1].split('\n'):
            _, name, encoded = line.split(' ')
            data = self.strict64(encoded, 'SUBTREE_BASE64')
            lines.append((name, data[:4], data[4:], line + '\n'))
        assert len(lines) <= 64 and len({line[:2] for line in lines}) == len(lines)
        return {'origin': origin, 'size': int(size), 'root': node, 'body': head + '\n', 'lines': lines, 'text': text}

    def lines_for(self, rule, checkpoint, key):
        return [line for line in checkpoint['lines'] if self.eq(rule, line[0], key[0]) and line[1] == key[1]]

    def log_lines(self, checkpoint, keys, latest):
        """The lines of the log keys, or None if one of them is not valid."""
        kept = []
        for key in keys:
            for _, _, payload, line in self.lines_for('log line name', checkpoint, key):
                if not signs(key, checkpoint, payload) or key[2] != 'ed25519' and time_of(payload) > latest:
                    return None
                kept.append(line)
        return kept

    def policy(self, lines, *, count_ml_dsa_44=False):
        filled = [re.sub('<([a-z0-9-]+)>', lambda match: verifier_keys[match[1]], line.replace('<url>', 'http://127.0.0.1')) for line in lines]
        return shared.parse_policy(''.join(line + '\n' for line in filled).encode(), count_ml_dsa_44=count_ml_dsa_44)

    def check(self, checkpoint, policy, at, skew=30):
        """The policy result: whether the quorum is met, and the numbers of logs and counted witnesses."""
        logs, witnesses, _, _ = policy
        signed = []
        for key in logs:
            lines = self.log_lines(checkpoint, [key], at + skew)
            need(lines is not None, 'TLOG_POLICY_LOG_SIGNATURE')
            if lines and self.eq('log origin', key[0], checkpoint['origin']):
                signed.append(key)
        counted = set()
        for name, key in witnesses.items():
            for _, _, payload, _ in self.lines_for('witness line name', checkpoint, key)[:1]:
                need(signs(key, checkpoint, payload), 'TLOG_POLICY_WITNESS_SIGNATURE')
                if shared.can_count(policy, key) and time_of(payload) <= at + skew:
                    counted.add(name)
        need(signed, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED')
        return shared.quorum_met(policy, counted), len(signed), len(counted)

    def signed(self, text, policy):
        """A checkpoint that a listed log of its origin signed, at any time."""
        checkpoint = self.parse(text)
        need(any(self.eq('log origin', key[0], checkpoint['origin']) and signs(key, checkpoint, line[2])
                 for key in policy[0] for line in self.lines_for('log line name', checkpoint, key)), 'CHECKPOINT_FOLLOW_LOG_SIGNATURE')
        return checkpoint

    # The witness.
    def record(self, value, origin):
        checkpoint = vector['checkpoints'][value['checkpoint']]
        need(value.get('form') is None, 'ADD_CHECKPOINT_STORE')
        size, time, octets = int(value.get('size', checkpoint['size'])), value['timestamp'], value.get('rootBytes', 32)
        need(not isinstance(time, dict) and self.eq('record origin', value.get('origin', checkpoint['origin']), origin), 'ADD_CHECKPOINT_STORE')
        need(self.within('size', size) and self.within('time', int(time)) and self.within('root bytes', octets), 'ADD_CHECKPOINT_STORE')
        node = (bytes.fromhex(checkpoint['rootHex']) + b'\0')[:octets]
        need(size > 0 or node == EMPTY, 'ADD_CHECKPOINT_STORE')
        return size, int(time), node

    def add(self, item):
        calls, reads = 0, 0
        details = lambda: {'signerCalls': calls, **({'storeReads': reads} if item.get('countReads') else {})}
        try:
            commit, at = item['call'].startswith('commit'), number_of(item.get('at', AT))
            need(not item.get('notFunctions') and self.number(at, 'signing clock'), 'ADD_CHECKPOINT_POLICY')
            need(not commit or self.within('attempts', item.get('attempts', 4)), 'ADD_CHECKPOINT_POLICY')
            checkpoint = self.parse(note_of(item))
            need('logKeysError' not in item, 'TypeError')
            kept = self.log_lines(checkpoint, [key_of(item['logKey'])], at + 30)
            if not kept:
                return {'expected': 'HTTP_403', **details()}
            size, time, records = 0, 0, item.get('reads', [])
            if commit and records and records[0] is not None:
                size, time, _ = self.record(records[0], checkpoint['origin'])
            if size:
                return {'expected': 'HTTP_409', 'latestSize': str(size), **details()}
            assert at >= time
            calls = 1
            signature = stored('witness', subtree_message(WITNESS[0], vector['checkpoints'][item['checkpoint']], at))
            # The other octets of a signature that is too short or too long do not count.
            need(self.eq('signer octets', len(signature) + {'long': 1, 'short': -1}.get(item.get('signer'), 0), 4627), 'ADD_CHECKPOINT_SIGNER_SIGNATURE')
            if item['call'] == 'commitThenSign':
                size, time, node = self.record(records[1], checkpoint['origin'])
                need(size >= checkpoint['size'] and time >= at and node == checkpoint['root'], 'ADD_CHECKPOINT_STORE')
                assert size == checkpoint['size']
            line = f'\u2014 {WITNESS[0]} {base64.b64encode(WITNESS[1] + at.to_bytes(8, "big") + signature).decode()}\n'
            return {'expected': 'HTTP_200', 'noteLines': labels([*kept, line]), **details()}
        except Refused as refused:
            return {'expected': str(refused), **details()}

    processAddCheckpoint = processAddCheckpointBytes = commitAddCheckpoint = commitThenSign = add

    def parseAddCheckpointRequest(self, item):
        hashes = [self.strict64(text, 'ADD_CHECKPOINT_PROOF') for text in item['proof']]
        self.parse(note_of(item))
        return {'expected': 'VALID', 'hashes': len(hashes)}

    def parseCheckpointEnvelope(self, item):
        return {'expected': 'VALID', 'size': str(self.parse(note_of(item))['size'])}

    def logSignatureStatus(self, item):
        at, skew = number_of(item.get('at', AT)), number_of(item.get('maxFutureSkew', 30))
        need(item['logKey'] is not None and isinstance(item.get('name', ''), str) and 'spkiHex' not in item and 'emptyKey' not in item, 'ADD_CHECKPOINT_POLICY')
        key = key_of(item['logKey'])
        need(key[2] == 'ed25519' or self.number(at, 'clock') and self.number(skew, 'skew'), 'ADD_CHECKPOINT_POLICY')
        return {'expected': 'VERIFIED' if self.log_lines(self.parse(note_of(item)), [key], at + skew) else 'INVALID'}

    def assertCheckpointLogSignature(self, item):
        _, name, encoded = texts[item['line']][:-1].split(' ')
        identifier = base64.b64decode(encoded)[:4]
        need(any(self.eq('asserted name', line[0], name) and line[1] == identifier for line in self.parse(note_of(item))['lines']), 'CHECKPOINT_LOG_SIGNATURE_REQUIRED')
        return {'expected': 'PRESENT'}

    def selectMlDsa87Key(self, item):
        found = [name for name in item['names'] if self.eq('candidate name', name, WITNESS[0])]
        need(found, 'NOTE_KEY_UNKNOWN')
        need(len(found) == 1, 'NOTE_KEY_AMBIGUOUS')
        return {'expected': 'SELECTED'}

    # The clients of a witness.
    def response(self, lines, checkpoint, key):
        own = []
        for line in lines:
            _, name, encoded = line[:-1].split(' ')
            if self.eq('response name', name, key[0]) and base64.b64decode(encoded)[:4] == key[1]:
                own.append((self.strict64(encoded, 'ADD_CHECKPOINT_RESPONSE')[4:], line))
        need(len(own) == 1, 'ADD_CHECKPOINT_RESPONSE')
        assert signs(key, checkpoint, own[0][0]) and time_of(own[0][0]) <= AT + 30
        return own[0][1]

    def postAddCheckpoint(self, item):
        self.response(map(line_of, item['reply']), self.parse(note_of(item)), key_of(item.get('witness', 'witness')))
        return {'expected': 'HTTP_200'}

    def witness_line(self, checkpoint, key):
        own = self.lines_for('witness line name', checkpoint, key)
        need(len(own) == 1 and signs(key, checkpoint, own[0][2]), 'MONITOR_WITNESS_SIGNATURE')
        assert time_of(own[0][2]) <= AT + 30

    def getMonitorCheckpoint(self, item):
        checkpoint = self.parse(note_of(item))
        need(self.eq('answer origin', checkpoint['origin'], item.get('origin', checkpoint['origin'])), 'MONITOR_ORIGIN')
        need(self.log_lines(checkpoint, [key_of(item['logKey'])], AT + 30), 'MONITOR_LOG_SIGNATURE')
        self.witness_line(checkpoint, key_of(item['witness']))
        return {'expected': 'HTTP_200'}

    def verifyCheckpointPolicy(self, item):
        met, logs, witnesses = self.check(self.parse(note_of(item)), self.policy(item['policy']), AT)
        need(met, 'TLOG_POLICY_QUORUM_NOT_MET')
        return {'expected': 'VALID', 'logs': logs, 'witnesses': witnesses}

    def collectSubtreeSignatures(self, item):
        logs, witnesses, _, _ = self.policy(item['policy'])
        at = item.get('at', AT)
        checkpoint = self.parse(note_of(item))
        need(self.number(at, 'clock'), 'SUBTREE_COLLECT_CLOCK')
        need(self.log_lines(checkpoint, [key for key in logs if self.eq('log origin', key[0], checkpoint['origin'])], at + 30), 'SUBTREE_COLLECT_LOG_SIGNATURE')
        # The request has the line of the witness as it stands, so another name is refused before it is sent.
        return {'expected': 'DONE', 'witnesses': ['SUBTREE_WITNESS_KEY' if self.lines_for('witness line name', checkpoint, key) else 'WITNESS_NO_LINE' for key in witnesses.values()]}

    def quorumIntersection(self, item):
        """All witnesses are needed. A key name counts once if one member of the quorum has all of its keys."""
        policy = self.policy(item['policy'], count_ml_dsa_44=count_for(item))
        quorum = policy[3]
        try:
            witnesses, groups = shared.reachable_quorum(policy)
        except shared.Refused as error:
            return {'expected': str(error)}
        names, listed = {name: key[0] for name, key in witnesses.items()}, {name: members for name, (_, members) in groups.items()}
        assert all(threshold == len(members) for threshold, members in groups.values())
        held = lambda name: [names[name]] if name in names else [key for member in listed[name] for key in held(member)]
        every = held(quorum)

        def cost(name):
            own = held(name)
            if all(self.eq('quorum name', key, own[0]) for key in own) and len(own) == every.count(own[0]):
                return 1
            costs = [cost(member) for member in listed.get(name, [])]
            return sum(costs) if costs and None not in costs else None
        return {'expected': 'DONE', 'minKeys': len(every), 'minNames': cost(quorum)}

    def verifySubtreeSignatures(self, item):
        need(any(self.eq('listed origin', key[0], item['origin']) for key in self.policy(item['policy'])[0]), 'SUBTREE_SIGNATURES_ORIGIN')
        return {'expected': 'VALID'}

    def collectWitnessLines(self, item):
        checkpoint, policy, requests = self.parse(note_of(item)), self.policy(item['policy']), []
        try:
            (_, key), = policy[1].items()
            own = self.lines_for('witness line name', checkpoint, key)
            need(item.get('keepLines') or not own, 'WITNESS_COLLECT_LISTED_LINE')
            self.check(checkpoint, policy, AT)
            lines = [line[3] for line in checkpoint['lines']]
            if own:
                self.response([own[0][3]], checkpoint, key)
            else:
                requests.append(labels(self.log_lines(checkpoint, policy[0], AT + 30)))
                lines.append(self.response(map(line_of, item['reply']), checkpoint, key))
            met, _, _ = self.check(self.parse(checkpoint['body'] + '\n' + ''.join(lines)), policy, AT)
            return {'expected': 'QUORUM_MET' if met else 'QUORUM_NOT_MET', 'noteLines': labels(lines), 'requestLines': requests}
        except Refused as refused:
            return {'expected': str(refused), 'requestLines': requests}

    # Checkpoints that are compared.
    def broken(self, tree):
        return tree['size'] == 0 and tree['root'] != EMPTY

    def compare_views(self, item, views):
        policy = self.policy(item['policy'])
        given = self.signed(note_of(item), policy)
        results, seen = [], [('stored', given)]
        for name, key in policy[1].items():
            try:
                checkpoint = self.parse(note_of(views[name.decode()]))
                need(self.eq('answer origin', checkpoint['origin'], given['origin']), 'MONITOR_ORIGIN')
                try:
                    seen.append((name.decode(), self.signed(checkpoint['text'], policy)))
                except Refused:
                    raise Refused('MONITOR_LOG_SIGNATURE') from None
                need(self.log_lines(checkpoint, [log for log in policy[0] if self.eq('log origin', log[0], given['origin'])], AT + 30), 'MONITOR_LOG_SIGNATURE')
                self.witness_line(checkpoint, key)
                results.append('VALID')
            except Refused as refused:
                results.append(str(refused))
        distinct = []
        for label, tree in seen:
            if not any(self.eq('fork size', other['size'], tree['size']) and other['root'] == tree['root'] for _, other in distinct):
                distinct.append((label, tree))
        evidence = [[label, next(other for other, _ in seen if other != label)] for label, tree in distinct if self.broken(tree)]
        whole = sorted((entry for entry in distinct if self.within('fork size', entry[1]['size'])), key=lambda entry: entry[1]['size'])
        for i, (label, tree) in enumerate(whole):
            for other, larger in whole[i + 1:]:
                same_size = tree['size'] == larger['size']
                if same_size or tree_root(trees[larger['root'].hex()][:tree['size']]) != tree['root']:
                    evidence.append([label, other])
        return {'expected': 'INCONSISTENT' if evidence else 'CONSISTENT' if set(results) == {'VALID'} else 'INCOMPLETE', 'witnesses': results, 'evidence': evidence}

    def compareWitnessViews(self, item):
        result = self.compare_views(item, {item['prefix']: item['view']})
        del result['evidence']
        return result

    def compareManyWitnessViews(self, item):
        return self.compare_views(item, item['views'])

    def compareCheckpoints(self, item):
        policy = self.policy(item['policy'])
        a, b = (self.signed(note_of(item[name]), policy) for name in ('stored', 'received'))
        assert (a['size'], a['root']) == (b['size'], b['root'])
        return {'expected': 'SAME'}

    def evidence(self, a, b, proof):
        """No proof is needed for two roots of one size or for an empty tree with a wrong root."""
        need((self.broken(a) or self.broken(b) or a['size'] == b['size'] and a['root'] != b['root']) and self.within('needless hashes', len(proof)), 'CHECKPOINT_FOLLOW_EVIDENCE')

    def verifyInconsistency(self, item):
        policy = self.policy(item['policy'])
        a, b = (self.signed(note_of(item[name]), policy) for name in ('stored', 'received'))
        need(self.eq('pair origin', a['origin'], b['origin']), 'CHECKPOINT_FOLLOW_ORIGIN')
        self.evidence(a, b, item['proof'])
        return {'expected': 'HOLDS'}

    def witnessFaults(self, item):
        logs, witnesses, _, _ = self.policy(item['policy'])
        a, b = (self.parse(note_of(item[name])) for name in ('stored', 'received'))
        need(self.eq('pair origin', a['origin'], b['origin']), 'CHECKPOINT_FOLLOW_ORIGIN')
        need(any(self.eq('listed origin', key[0], a['origin']) for key in logs), 'WITNESS_FAULTS_ORIGIN')
        no_proof = self.broken(a) or self.broken(b) or a['size'] == b['size'] and a['root'] != b['root']
        given = no_proof or not self.within('needless hashes', len(item['proof']))
        if given:
            self.evidence(a, b, item['proof'])
        two_trees = given and not (self.eq('fork size', a['size'], b['size']) and a['root'] == b['root'])
        faults = []
        for key in witnesses.values():
            lines = [self.lines_for('witness line name', checkpoint, key) for checkpoint in (a, b)]
            if all(lines) and all(signs(key, checkpoint, line[0][2]) for checkpoint, line in zip((a, b), lines)):
                assert len({time_of(line[0][2]) for line in lines}) == 1
                faults.append(['INCONSISTENT_TREES'] if two_trees else [])
        return {'expected': 'DONE', 'faults': faults}

    def checkWitnessState(self, item):
        read = [self.parse(note_of(note)) for note in item['notes']]
        for checkpoint in read:
            if not any(signs(WITNESS, checkpoint, line[2]) for line in self.lines_for('witness line name', checkpoint, WITNESS)):
                return {'expected': 'WITNESS_RESTORE_NOTE', 'fault': 'MONITOR_WITNESS_SIGNATURE'}
        need(all(self.eq('note origin', checkpoint['origin'], read[0]['origin']) for checkpoint in read), 'WITNESS_RESTORE_ORIGIN')
        return {'expected': 'BEHIND' if len({checkpoint['root'] for checkpoint in read}) == 1 else 'INCONSISTENT'}

    # The log.
    def state(self, value):
        checkpoint = vector['checkpoints'][value['checkpoint']]
        size, node = int(value.get('size', checkpoint['size'])), bytes.fromhex(checkpoint['rootHex'])
        return size, node, self.within('size', size) and (size > 0 or node == EMPTY)

    def checkLogState(self, item):
        size, node, valid = self.state(item['state'])
        need(valid, 'TLOG_RESTORE_STATE')
        policy = self.policy(item['policy'])
        read = [self.signed(note_of(note), policy) for note in item['notes']]
        need(all(self.eq('note origin', checkpoint['origin'], read[0]['origin']) for checkpoint in read), 'TLOG_RESTORE_ORIGIN')
        largest = max(read, key=lambda checkpoint: checkpoint['size'])
        assert size <= largest['size'] and not any(map(self.broken, read))
        if any(checkpoint['size'] == largest['size'] and checkpoint['root'] != largest['root'] for checkpoint in read):
            return {'expected': 'INCONSISTENT'}
        # The files of the state are used only if it is the largest tree. Here they have wrong octets.
        need(not (self.eq('file size', size, largest['size']) and node == largest['root'] and item['state'].get('files')), 'TLOG_TILES_ROOT')
        return {'expected': 'CURRENT' if tree_root(trees[largest['root'].hex()][:size]) == node else 'INCONSISTENT'}

    def commitAppend(self, item):
        entries = 'UNKNOWN' if 'previous' in item else 'NOT_COMMITTED'
        try:
            size, node, valid = self.state(item['state'])
            need(valid, 'TLOG_COMMIT_READ')
            if 'previous' in item:
                before, old, valid = self.state(item['previous'])
                assert valid
                if not (self.eq('repeat size', size, before) and node == old):
                    need(size > before and tree_root(trees[node.hex()][:before]) == old, 'TLOG_COMMIT_READ')
                    assert trees[node.hex()][before:before + len(item['entries'])] != item['entries']
                entries = 'NOT_COMMITTED'
            need(self.within('size', size + len(item['entries'])), 'TLOG_TILES_RANGE')
            entries, at = 'COMMITTED', item.get('at', AT)
            need(self.number(at, 'signing clock'), 'TLOG_COMMIT_CLOCK')
            grown = [*trees[node.hex()], *item['entries']]
            tree = {'origin': key_of(item['logKey'])[0], 'size': len(grown), 'rootHex': tree_root(grown).hex()}
            try:
                stored(item['logKey'], subtree_message(tree['origin'], tree, at))
            except ValueError:
                raise Refused('no stored signature') from None
            return {'expected': 'DONE', 'size': str(size + len(item['entries'])), 'published': True}
        except Refused as refused:
            return {'expected': str(refused), 'entries': entries}

    def publishCheckpoint(self, item):
        policy, at = self.policy(item['policy']), item.get('at', AT)
        need(self.within('attempts', item.get('attempts', 4)), 'TLOG_PUBLISH_SETTINGS')
        need(self.number(at, 'clock'), 'TLOG_PUBLISH_CLOCK')
        following = self.parse(note_of(item['next']))
        met = self.check(following, policy, at)[0]
        result = lambda code, checkpoint, met: {'expected': code, 'quorumMet': met, **({'noteBytes': len(checkpoint['text'].encode())} if item.get('countBytes') else {}),
                                                'noteLines': labels([line[3] for line in checkpoint['lines']])}
        if 'stored' in item:
            current = self.parse(note_of(item['stored']))
            current_met = self.check(current, policy, at)[0]
            need(self.eq('pair origin', current['origin'], following['origin']), 'TLOG_PUBLISH_ORIGIN')
            assert following['size'] >= current['size']
            if following['size'] == current['size']:
                need(following['root'] == current['root'], 'TLOG_PUBLISH_ROOT')
                assert following['body'] == current['body']
                logs, witnesses, _, _ = policy
                keys, eligible, extra = [*logs, *witnesses.values()], [], []
                listed = []
                for key in keys:
                    # Ed25519 lines are equal here, and of two witness lines with one time the stored one stays.
                    lines = [line for checkpoint in (current, following) for line in self.lines_for('witness line name', checkpoint, key)]
                    if lines:
                        listed.append(lines[0])
                        priority = eligible if key in logs or shared.can_count(policy, key) else extra
                        priority.append(len(listed) - 1)
                others = [line for checkpoint in (following, current) for line in checkpoint['lines'] if not any(line in self.lines_for('witness line name', checkpoint, key) for key in keys)]
                order = [*listed, *others]
                header = following['body'] + '\n'
                octets, kept = len(header.encode()), set()
                for index in [*eligible, *extra, *range(len(listed), len(order))]:
                    size = len(order[index][3].encode())
                    if self.within('note octets', octets + size):
                        kept.add(index)
                        octets += size
                following = self.parse(header + ''.join(line[3] for index, line in enumerate(order) if index in kept))
                met = self.check(following, policy, at)[0]
            later = self.check(following, policy, 2**53 - 1, 0)[0]
            if not met and current_met and not (self.eq('published size', following['size'], current['size']) and later):
                return result('KEPT', current, current_met)
        return result('PUBLISHED', following, met)

    # Files of the log.
    def formatTilePath(self, item):
        need(self.within('level', item['level']), 'TLOG_TILES_PATH')
        return {'expected': 'VALID', 'path': f'tile/{item["level"]}/{item["index"]:0>3}'}

    def entriesFromTiles(self, item):
        need(self.within('bundle octets', 2 + item['octets']), 'TLOG_TILES_ENTRIES')
        return {'expected': 'VALID', 'entryBytes': [item['octets']]}

    def appendEntries(self, item):
        files = {'tile/0/000.p/1': bytearray(sha(b'\0entry')), 'tile/entries/000.p/1': bytearray(b'\0\5entry')}
        if 'changed' in item:
            files[item['changed']][-1] ^= 1
        node, bundle = files.values()
        need(node == sha(b'\0entry'), 'TLOG_TILES_ROOT')
        need(sha(b'\0' + bundle[2:]) == node, 'TLOG_TILES_ENTRY_HASH')
        return {'expected': 'VALID', 'size': '2'}

    def readTile(self, item):
        width = int(item['path'].rpartition('/')[2])
        partial, full = item['replies']
        # The status alone says that the partial file is gone, so its body is not needed.
        assert partial['status'] in (404, 410) and partial['cut'] and full == {'octets': 32 * 256}
        return {'expected': 'VALID', 'bytes': 32 * width, 'requests': 2}

    def parseTlogProof(self, item):
        need(self.eq('proof header', item['header'], 'c2sp.org/tlog-proof@v1'), 'TLOG_PROOF_SYNTAX')
        self.parse(note_of(item))
        return {'expected': 'VALID', 'index': '0'}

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
    result = model.run({**case['input'], 'id': case['id']})
    assert result == given[label], (label, result, given[label])
assert used == {(item['key'], item['inputSha256']) for item in vector['signatures']}


def changed(other):
    found = []
    for label, case in cases.items():
        try:
            result = other.run({**case['input'], 'id': case['id']})
        except (AssertionError, KeyError, ValueError, TypeError):
            # The changed rule leads out of the model. This is not counted as a change.
            continue
        if result != given[label]:
            found.append(label)
    return found


controls = {(rule, way): Model((rule, way)) for rule in EQUALITIES for way in ('<=', '>=')}
controls.update({(rule, step): Model(limits={**LIMITS, rule: value + step}) for rule, value in LIMITS.items() for step in (-1, 1)})
quiet = {name for name, other in controls.items() if not changed(other)}
assert quiet == set(UNCHANGED), sorted(quiet ^ set(UNCHANGED), key=str)
print(f'{len(cases)} cases, {len(vector["lines"])} lines, {len(vector["signatures"])} signatures, {len(controls) - len(quiet)} red controls')
