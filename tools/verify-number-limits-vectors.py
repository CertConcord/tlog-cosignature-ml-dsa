#!/usr/bin/env python3
"""Independently check vectors/number-limits.json.

Builds the texts from their parts, verifies the stored signatures, and derives the result of each
call from the rules of the draft with a small reader of its own. Each limit is one number in LIMITS.
Red controls move each of them by one in both directions, and each move must change a case.
"""

import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('verify_checkpoint_follow', root / 'tools/verify-checkpoint-follow-vectors.py')
follow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(follow)
shared = follow.shared
raw_file = (root / 'vectors/number-limits.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
sources = []
for entry in vector['sources']:
    data = (root / entry['path']).read_bytes()
    assert hashlib.sha256(data).hexdigest() == entry['sha256'], entry['path']
    sources.append(json.loads(data))
capacity, log_source = sources
PREFIX, TOP, AT = 'number-limits-', 2**64 - 1, vector['at']
sha256 = lambda data: hashlib.sha256(data).digest()
W, L, ROOT = vector['keys']['witness']['name'], vector['keys']['log']['name'], bytes.fromhex(vector['rootHex'])

# The largest accepted value, or the smallest one where the name ends in `least`.
LIMITS = {
    'name bytes': 255, 'request bytes': 1048576, 'monitor note bytes': 1048576 - 7 + 6449, 'response bytes': 8192, 'add response bytes': 65536,
    'signature lines': 64, 'checkpoint lines least': 3, 'root bytes least': 32, 'root bytes': 32, 'payload bytes least': 5, 'text before the empty line least': 1,
    'range line least': 1, 'request first part': 2929, 'request lines after the range': 64, 'add first part': 21 + 4 + 63 * 45, 'proof hashes': 63, 'size': TOP, 'size digits': 20,
    'time least': 0, 'signing time least': 1, 'skew least': 0, 'inclusion hashes': 64, 'extra bytes least': 1, 'response payload least': 13, 'monitor signature least': 9,
    'policy log fields least': 1, 'policy witness fields': 3, 'policy quorum fields least': 1, 'key material least': 1, 'key name least': 1, 'own lines': 1,
}
WHITE_SPACE = {*range(0x09, 0x0e), 0x20, 0x85, 0xa0, 0x1680, *range(0x2000, 0x200b), 0x2028, 0x2029, 0x202f, 0x205f, 0x3000}
SURROGATES = range(0xd800, 0xe000)


def width(code):
    return 1 if code < 0x80 else 2 if code < 0x800 else 3 if code < 0x10000 else 4


class Refused(Exception):
    pass


def need(condition, code):
    if not condition:
        raise Refused(code)


def text_of(parts):
    text = ''
    for part in parts:
        if isinstance(part, str):
            text += part
        elif 'repeat' in part:
            text += part['repeat'] * part['times']
        elif 'line' in part:
            text += vector['lines'][part['line']]['text']
        elif 'key' in part:
            text += vector['verifierKeys'][part['key']]
        else:
            text += base64.b64encode(bytes.fromhex(part['base64']) + bytes.fromhex(part.get('fill', '00')) * part.get('times', 0)).decode()
    return text


def strict64(text, code):
    try:
        data = base64.b64decode(text, validate=True)
    except ValueError:
        data = None
    need(data is not None and base64.b64encode(data).decode() == text, code)
    return data


def raw_key(name):
    item = vector['keys'][name]
    return bytes.fromhex(item['spkiHex'])[-(2592 if item['algorithm'] == 'ml-dsa-87' else 1312):]


def key_id(name, key, role):
    """The signed-note ID of a C2SP key, or the experimental hint of a witness key of ML-DSA-87."""
    item = vector['keys'][key]
    if role == 'witness' and item['algorithm'] == 'ml-dsa-87':
        return sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + bytes.fromhex(item['spkiHex']))[:4]
    kind = b'\x06' if item['algorithm'] == 'ml-dsa-44' else LOG_TYPE
    return sha256(name.encode() + b'\n' + kind + raw_key(key))[:4]


# The private signature type of the log key is what stands before the raw key in its verifier key.
LOG_TYPE = base64.b64decode(vector['verifierKeys']['log'].split('+', 2)[2])[:-2592]
keys = {'log': shared.verifier_key(vector['verifierKeys']['log'].encode(), 'log'), 'witness': shared.verifier_key(vector['verifierKeys']['witness'].encode(), 'witness')}
assert keys['log'][:3] == (L, key_id(L, 'log', 'log'), 'ml-dsa-87') and keys['witness'][:3] == (W, key_id(W, 'witness', 'witness'), 'ml-dsa-87')
genuine = {}
for label, line in vector['lines'].items():
    name, identifier, payload = follow.split_line(line['text'])
    key = keys[line['key']]
    assert (name, identifier) == key[:2] and payload[:8] == int(line['timestamp']).to_bytes(8, 'big'), label
    assert shared.ml_dsa_verifies(key, L, int(line['size']), bytes.fromhex(line['rootHex']), payload), label
    genuine[line['text']] = line


def signed_input(name, origin, start, end, node, time):
    return b'subtree/v1\n\0' + bytes([len(name)]) + name.encode() + time.to_bytes(8, 'big') + bytes([len(origin)]) + origin.encode() + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + node


def stored(key, message):
    """The one stored signature of a key over a message. It is genuine."""
    found, = (item for item in vector['signatures'] if item['key'] == key and item['inputSha256'] == sha256(message).hex())
    signature = shared.strict_base64(found['base64'])
    shared.ml_dsa_87.verify(raw_key(key), message, signature)
    used.add((key, found['inputSha256']))
    return signature


used = set()


class Model:
    def __init__(self, limits=LIMITS):
        self.limit = limits

    def within(self, name, value):
        return value >= self.limit[name + ' least'] if name + ' least' in self.limit and name not in self.limit else value <= self.limit[name]

    def name_ok(self, codes):
        size = sum(width(code) for code in codes)
        return 0 < len(codes) and self.within('name bytes', size) and not any(code < 0x20 or code == 0x2b or code in WHITE_SPACE or code in SURROGATES for code in codes)

    def note(self, text, limit='request bytes'):
        need(self.within(limit, len(text.encode())) and '\r' not in text and text.endswith('\n'), 'CHECKPOINT_ENCODING')
        cut = text.find('\n\n')
        need(cut >= 0 and self.within('text before the empty line', cut), 'CHECKPOINT_ENCODING')
        lines = text[:cut].split('\n')
        need(self.within('checkpoint lines', len(lines)) and all(lines[3:]), 'CHECKPOINT_ENCODING')
        need(self.name_ok([ord(char) for char in lines[0]]), 'SUBTREE_NAME')
        size = int(lines[1])
        node = strict64(lines[2] if len(lines) > 2 else '!', 'SUBTREE_BASE64')
        need(self.limit['root bytes least'] <= len(node) <= self.limit['root bytes'], 'CHECKPOINT_ROOT')
        written, found, seen = text[cut + 2:-1].split('\n'), [], set()
        need(self.within('signature lines', len(written)), 'CHECKPOINT_SIGNATURE_LIMIT')
        for line in written:
            match = re.fullmatch('\u2014 (.+) ([A-Za-z0-9+/=]+)', line)
            need(match and self.name_ok([ord(char) for char in match[1]]), 'CHECKPOINT_SIGNATURE')
            payload = strict64(match[2], 'SUBTREE_BASE64')
            need(self.within('payload bytes', len(payload)), 'CHECKPOINT_SIGNATURE')
            need((match[1], payload[:4]) not in seen, 'CHECKPOINT_DUPLICATE_SIGNATURE')
            seen.add((match[1], payload[:4]))
            found.append((match[1], payload[:4], payload[4:], line + '\n'))
        return lines[0], size, node, found

    def times(self, case, code, least='time'):
        at, skew = case.get('at', AT), case.get('maxFutureSkew', 30)
        need(self.within(least, at) and self.within('skew', skew), code)
        return at + skew

    def is_genuine(self, line, checkpoint):
        """A line is genuine only as one of the stored lines, for the same size and root."""
        item = genuine.get(line)
        return item is not None and (int(item['size']), bytes.fromhex(item['rootHex'])) == checkpoint[1:3]

    # Each function has the name of the call and returns the recorded result.
    def c2spNameBytes(self, case):
        codes = [0x61] * case['before'] + [case['codePoint']] + [0x62] * case['after']
        return {'expected': 'VALID', 'bytes': sum(map(width, codes))} if self.name_ok(codes) else {'expected': 'NULL'}

    def parseCheckpointEnvelope(self, case):
        _, size, _, lines = self.note(text_of(case['text']))
        return {'expected': 'VALID', 'size': str(size), 'signatures': len(lines)}

    def encodeSubtreeRequest(self, case):
        text = text_of(case['text'])
        cut = text.find('\n\n')
        if cut >= self.limit['text before the empty line least'] and text[cut + 2:].count('\n') > 1:
            raise Refused('SUBTREE_ONE_WITNESS')
        self.note(text)
        return {'expected': 'VALID', 'bytes': len(f'subtree 0 1\n{base64.b64encode(ROOT).decode()}\n\n{text}'.encode())}

    def parseSubtreeRequest(self, case):
        text = text_of(case['text'])
        need(self.within('request bytes', len(text.encode())), 'SUBTREE_REQUEST')
        cut = text.find('\n\n')
        need(self.within('text before the empty line', cut), 'SUBTREE_REQUEST')
        first, *lines = text[:cut].split('\n')
        # An empty first line cannot be followed by the first empty line of the text.
        need(self.within('range line', len(first)), 'SUBTREE_RANGE')
        need(self.within('request first part', cut) and self.within('request lines after the range', len(lines)), 'SUBTREE_REQUEST')
        need(re.fullmatch('subtree [0-9]+ [0-9]+', first), 'SUBTREE_RANGE')
        hashes = [strict64(line, 'SUBTREE_BASE64') for line in lines]
        self.note(text[cut + 2:])
        return {'expected': 'VALID', 'hashes': len(hashes) - 1}

    def processSignSubtreeBytes(self, case):
        text = text_of(case['text'])
        # The one signature line has another name than the witness, so a request that can be read is refused as 403.
        status = 400
        if self.within('request bytes', len(text.encode())):
            _, _, _, ((name, _, _, _),) = self.note(text[text.index('\n\n') + 2:])
            assert name != W
            status = 403
        return {'expected': f'HTTP_{status}', 'bodyBytes': 0, 'signerCalls': 0}

    def response(self, text):
        need(self.within('response bytes', len(text)) and text.endswith('\n'), 'SUBTREE_RESPONSE_ENCODING')
        need(len(strict64(text[:-1], 'SUBTREE_BASE64')) == 4627, 'SUBTREE_SIGNATURE_LENGTH')
        raise AssertionError('no case has a genuine response')

    def parseSubtreeResponse(self, case):
        return self.response(text_of(case['text']))

    def postSignSubtree(self, case):
        text = text_of(case['reply'])
        try:
            need(self.within('response bytes', len(text)), 'SUBTREE_HTTP_BODY_LIMIT')
            return self.response(text)
        except Refused as refused:
            return {'expected': str(refused), 'requests': 1}

    def verifySubtreeCheckpoint(self, case):
        latest = self.times(case, 'CHECKPOINT_TIME')
        checkpoint = self.note(text_of(case['text']))
        (name, identifier, payload, line), = checkpoint[3]
        need(name == W and identifier == key_id(W, case['key'], 'witness'), 'SUBTREE_WITNESS_KEY')
        need(len(payload) == 8 + (2420 if case['key'] == 'mlDsa44Witness' else 4627), 'CHECKPOINT_SIGNATURE')
        time = int.from_bytes(payload[:8], 'big')
        need(time, 'CHECKPOINT_TIMESTAMP_ZERO')
        need(time <= latest, 'CHECKPOINT_FUTURE')
        need(self.is_genuine(line, checkpoint), 'CHECKPOINT_SIGNATURE')
        return {'expected': 'VALID', 'size': str(checkpoint[1])}

    def validSubtreeProof(self, case):
        # No range fits in an empty tree. A range that is the whole tree has its root. The root is the one of an
        # empty tree, so only the size refuses the case with size 0.
        assert (case['start'], case['end']) == (0, 1) and case['size'] in (0, 1)
        assert bytes.fromhex(case['tree']['fill']) == sha256(b'') and case['tree']['bytes'] == 32
        return {'expected': 'TRUE' if case['end'] == case['size'] and case['node'] == case['tree'] else 'FALSE'}

    def subtreeInput(self, case):
        start, end, time = (int(case[name]) for name in ('start', 'end', 'timestamp'))
        need(0 <= start <= end and self.within('size', end) and (time == 0 or start == 0), 'SUBTREE_CONTEXT')
        need(self.within('time', time) and self.within('size', time), 'SUBTREE_INTEGER')
        return {'expected': 'VALID', 'bytes': len(b'subtree/v1\n\0') + 1 + len(W) + 8 + 1 + len(L) + 8 + 8 + 32}

    def verifyCosignature(self, case):
        signature = stored('witness', signed_input(W, L, 0, 1, ROOT, int(case['timestamp']))) + b'\0'
        return {'expected': 'TRUE' if signature[:case['signatureBytes']] == signature[:-1] else 'FALSE'}

    def add_request(self, text):
        need(self.within('request bytes', len(text.encode())), 'ADD_CHECKPOINT_REQUEST')
        cut = text.find('\n\n')
        need(self.within('text before the empty line', cut) and self.within('add first part', cut), 'ADD_CHECKPOINT_REQUEST')
        first, *lines = text[:cut].split('\n')
        need(self.within('proof hashes', len(lines)), 'ADD_CHECKPOINT_PROOF')
        size = first.removeprefix('old ')
        need(size != first and re.fullmatch('0|[1-9][0-9]*', size) and self.within('size digits', len(size)) and self.within('size', int(size)), 'ADD_CHECKPOINT_OLD_SIZE')
        hashes = [strict64(line, 'ADD_CHECKPOINT_PROOF') if len(line) == 44 else need(False, 'ADD_CHECKPOINT_PROOF') for line in lines]
        return int(size), hashes, self.note(text[cut + 2:])

    def parseAddCheckpointRequest(self, case):
        size, hashes, _ = self.add_request(text_of(case['text']))
        return {'expected': 'VALID', 'oldSize': str(size), 'hashes': len(hashes)}

    def processAddCheckpoint(self, case):
        need(self.within('signing time', case.get('at', AT)), 'ADD_CHECKPOINT_POLICY')
        old, hashes, checkpoint = self.add_request(text_of(case['text']))
        assert self.log_status(checkpoint, self.times(case, 'ADD_CHECKPOINT_POLICY')) == 'VERIFIED'
        state = case.get('state', {'size': '0', 'timestamp': '0'})
        size, node = int(state['size']), bytes.fromhex(state.get('rootHex', ''))
        need(self.within('size', size) and (size == 0 or self.limit['root bytes least'] <= len(node) <= self.limit['root bytes']), 'ADD_CHECKPOINT_POLICY')
        if old != size:
            return {'expected': 'HTTP_409', 'bodyBytes': len(f'{size}\n'), 'signerCalls': 0}
        assert size == 0 and not hashes or size == 1 and checkpoint[1] == 2 and sha256(b'\1' + node[:32] + hashes[0]) == checkpoint[2]
        signature = stored('witness', signed_input(W, L, 0, checkpoint[1], checkpoint[2], case.get('at', AT)))
        line = f'\u2014 {W} {base64.b64encode(key_id(W, "witness", "witness") + case.get("at", AT).to_bytes(8, "big") + signature).decode()}\n'
        text = text_of(case['text'])
        # JavaScript counts the dash as one character.
        return {'expected': 'HTTP_200', 'bodyBytes': len(line), 'signerCalls': 1, 'noteBytes': len((text[text.index('\n\n') + 2:] + line).encode())}

    def processAddCheckpointBytes(self, case):
        need(self.within('signing time', case.get('at', AT)), 'ADD_CHECKPOINT_POLICY')
        text = text_of(case['text'])
        if not self.within('request bytes', len(text)):
            return {'expected': 'HTTP_400', 'bodyBytes': 0, 'signerCalls': 0}
        assert case['previousKey'] == 'empty object'
        raise Refused('ADD_CHECKPOINT_POLICY')

    def processAddCheckpointWithPreviousKey(self, case):
        count, name = case['logLines'], 'w' * case['witnessNameBytes']
        # An Ed25519 line has 68 bytes of payload; a line of the witness has 4639.
        encoded = lambda size: (size + 2) // 3 * 4
        line = lambda label, size: len(f'\u2014 {label} '.encode()) + encoded(size) + 1
        body = capacity['baseBodyAscii'] + capacity['extensionAscii'] * capacity['extensionBytes'] + '\n'
        origin, size, node = body.split('\n')[:3]
        notes = len(body) + 1 + sum(line(capacity['origin'] + 'x' * (0 if index else case['firstNameFill']), 68) for index in range(count)) + 2 * line(name, 4639)
        if not self.within('monitor note bytes', notes):
            return {'expected': 'HTTP_400', 'bodyBytes': 0, 'signerCalls': 0}
        for key in ('witness', 'oldWitness'):
            stored(key, signed_input(name, origin, 0, int(size), base64.b64decode(node), capacity['at']))
        return {'expected': 'HTTP_200', 'bodyBytes': 2 * (line(name, 4639) - 2), 'signerCalls': 2, 'noteBytes': notes}

    def processMonitorCheckpoint(self, case):
        text = text_of(case['text'])
        need(self.within('monitor note bytes', len(text)), 'MONITOR_POLICY')
        return {'expected': 'HTTP_200', 'bodyBytes': len(text)}

    def log_status(self, checkpoint, latest):
        (payload, line), = ((payload, line) for name, identifier, payload, line in checkpoint[3] if (name, identifier) == keys['log'][:2])
        time = int.from_bytes(payload[:8], 'big')
        return 'VERIFIED' if len(payload) == 8 + 4627 and 0 < time <= latest and self.is_genuine(line, checkpoint) else 'INVALID'

    def logSignatureStatus(self, case):
        return {'expected': self.log_status(self.note(text_of(case['text'])), self.times(case, 'ADD_CHECKPOINT_POLICY'))}

    def postAddCheckpoint(self, case):
        try:
            latest = self.times(case, 'ADD_CHECKPOINT_TIME')
        except Refused as refused:
            return {'expected': str(refused), 'requests': 0}
        text, status = text_of(case['reply']), case.get('status', 200)
        try:
            if status == 409:
                size = re.fullmatch('(0|[1-9][0-9]{0,19})\n', text)
                need(case['contentType'] == 'text/x.tlog.size' and size and self.within('size', int(size[1])), 'ADD_CHECKPOINT_CONFLICT_BODY')
                return {'expected': 'HTTP_409', 'latestSize': size[1], 'requests': 1}
            need(self.within('add response bytes', len(text.encode())), 'ADD_CHECKPOINT_HTTP_BODY_LIMIT')
            checkpoint = self.add_request(text_of(case['text']))[2]
            line = text.split('\n')[-2]
            payload = base64.b64decode(line.split(' ')[2])
            need(self.within('response payload', len(payload)), 'ADD_CHECKPOINT_RESPONSE')
            time = int.from_bytes(payload[4:12], 'big')
            assert 0 < time <= latest
            need(self.is_genuine(line + '\n', checkpoint), 'ADD_CHECKPOINT_SIGNATURE')
            return {'expected': 'HTTP_200', 'timestamp': str(time), 'requests': 1}
        except Refused as refused:
            return {'expected': str(refused), 'requests': 1}

    def witness_time(self, checkpoint, own, latest):
        need(0 < len(own) <= self.limit['own lines'] and self.within('monitor signature', len(own[0][2])), 'MONITOR_WITNESS_SIGNATURE')
        time = int.from_bytes(own[0][2][:8], 'big')
        need(0 < time <= latest, 'MONITOR_WITNESS_TIME')
        need(self.is_genuine(own[0][3], checkpoint), 'MONITOR_WITNESS_SIGNATURE')
        return {'expected': 'VALID', 'timestamp': str(time)}

    def checkWitnessLine(self, case):
        checkpoint = self.note(text_of(case['text']))
        return self.witness_time(checkpoint, checkpoint[3] * case['times'], AT + 30)

    def getMonitorCheckpoint(self, case):
        try:
            latest = self.times(case, 'MONITOR_TIME')
        except Refused as refused:
            return {'expected': str(refused), 'requests': 0}
        checkpoint = self.note(text_of(case['reply']), 'monitor note bytes')
        assert self.log_status(checkpoint, latest) == 'VERIFIED'
        try:
            return {**self.witness_time(checkpoint, [line for line in checkpoint[3] if line[:2] == keys['witness'][:2]], latest), 'requests': 1}
        except Refused as refused:
            return {'expected': str(refused), 'requests': 1}

    def formatTlogProof(self, case):
        need(self.within('inclusion hashes', case.get('nodes', 0)), 'TLOG_PROOF_LIMIT')
        need(self.within('extra bytes', case.get('extraBytes', 1)), 'TLOG_PROOF_EXTRA')
        need(not case.get('nodes'), 'TLOG_PROOF_HASH')
        text = f'c2sp.org/tlog-proof@v1\nextra {base64.b64encode(bytes(case["extraBytes"])).decode()}\nindex 0\n\n{text_of(case["checkpoint"])}'
        return {'expected': 'VALID', 'bytes': len(text.encode())}

    def verifier_key(self, text, role):
        name, identifier, material = text.split('+', 2)
        need(self.within('key name', len(name)) and self.name_ok([ord(char) for char in name] or [0x61]), 'VERIFIER_KEY')
        data = strict64(material, 'VERIFIER_KEY')
        need(self.within('key material', len(data)), 'VERIFIER_KEY')
        need(data.startswith(LOG_TYPE), 'VERIFIER_KEY_UNSUPPORTED')
        need(len(data) == len(LOG_TYPE) + 2592, 'VERIFIER_KEY')
        assert data[len(LOG_TYPE):] == raw_key(role) and bytes.fromhex(identifier) == key_id(name, role, role)
        return {'expected': 'VALID', 'algorithm': 'ml-dsa-87'}

    def parseVerifierKey(self, case):
        return self.verifier_key(text_of(case['text']), case['role'])

    def parseTlogPolicy(self, case):
        text = text_of(case['text'])
        need(text.endswith('\n'), 'TLOG_POLICY_ENCODING')
        names, count, quorum = set(), {'log': 0, 'witness': 0}, None
        for line in text[:-1].split('\n'):
            word, *rest = line.split()
            if word == 'log':
                need(self.within('policy log fields', len(rest)) and len(rest) <= 2, 'TLOG_POLICY_SYNTAX')
                self.verifier_key(rest[0] if rest else '!++', 'log')
            elif word == 'witness':
                need(2 <= len(rest) and self.within('policy witness fields', len(rest)), 'TLOG_POLICY_SYNTAX')
                names.add(rest[0])
                self.verifier_key(rest[1], 'witness')
            else:
                assert word == 'quorum'
                need(self.within('policy quorum fields', len(rest)) and len(rest) <= 1, 'TLOG_POLICY_SYNTAX')
                need(rest and (rest[0] == 'none' or rest[0] in names), 'TLOG_POLICY_NAME')
                quorum = rest[0]
                continue
            count[word] += 1
        return {'expected': 'VALID', 'logs': count['log'], 'witnesses': count['witness'], 'groups': 0, 'quorumNone': quorum == 'none'}

    def verifyCheckpointPolicy(self, case):
        assert self.parseTlogPolicy({'text': case['policy']})['witnesses'] == 1
        checkpoint = self.note(text_of(case['text']))
        assert self.log_status(checkpoint, AT + 30) == 'VERIFIED'
        (_, _, payload, line), = (item for item in checkpoint[3] if item[:2] == keys['witness'][:2])
        need(len(payload) == 8 + 4627 and self.is_genuine(line, checkpoint), 'TLOG_POLICY_WITNESS_SIGNATURE')
        return {'expected': 'VALID', 'witnesses': 1}

    def verifyConsistency(self, case):
        # Equal sizes need equal roots of 32 bytes and no hash.
        assert case['oldSize'] == case['newSize'] > 0
        sizes = [case[name]['bytes'] for name in ('oldRoot', 'newRoot')]
        right = all(self.limit['root bytes least'] <= size <= self.limit['root bytes'] for size in sizes) and case['oldRoot'] == case['newRoot'] and not case.get('nodes')
        return {'expected': 'TRUE' if right else 'FALSE'}

    def verifyConsistencyOfEmptyTrees(self, case):
        return {'expected': 'TRUE' if case['size'] == 0 else 'FALSE'}

    def result(self, case):
        try:
            return getattr(self, case['call'])(case)
        except Refused as refused:
            return {'expected': str(refused)}


cases = {case['id'].removeprefix(PREFIX): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) == 147
for name, case in cases.items():
    assert Model().result(case['input']) == {'expected': case['expected'], **case['details']}, (name, Model().result(case['input']), case['expected'], case['details'])
assert used == {(item['key'], item['inputSha256']) for item in vector['signatures']} and len(used) == len(vector['signatures']) == 5
assert {part['line'] for case in cases.values() for value in case['input'].values() if isinstance(value, list) for part in value if isinstance(part, dict) and 'line' in part} == set(vector['lines'])
for pair in vector['pairs']:
    first, second = (cases[name.removeprefix(PREFIX)] for name in pair)
    assert first['input']['call'] == second['input']['call'] and (first['expected'], first['details']) != (second['expected'], second['details']), pair
paired = {name for pair in vector['pairs'] for name in pair}
assert [case['id'] for case in vector['cases'] if case['id'] not in paired] == [item['id'] for item in vector['oneSided']]

# Each limit is held: a limit that is one higher or one lower gives another result for some case.
changed = {}
for name, value in LIMITS.items():
    for step in (-1, 1):
        model, wrong = Model({**LIMITS, name: value + step}), []
        for case_name, case in cases.items():
            try:
                same = model.result(case['input']) == {'expected': case['expected'], **case['details']}
            except (AssertionError, LookupError, ValueError):
                same = False
            if not same:
                wrong.append(case_name)
        changed[name, step] = wrong
# A number of 21 digits without a leading zero is above 2^64, so the limit of the size refuses it too.
missing = [key for key, wrong in changed.items() if not wrong]
assert missing == [('size digits', 1)], missing
print(f'number-limits vectors: {len(cases)} cases, {len(vector["pairs"])} pairs, {len(changed) - len(missing)} moved limits change a case')
