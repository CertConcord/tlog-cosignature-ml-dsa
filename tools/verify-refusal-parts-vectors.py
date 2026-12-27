#!/usr/bin/env python3
"""Independently check vectors/refusal-parts.json.

Derives the result of each call from the rules of the draft and verifies the signed texts of the
merged vectors with other libraries. Each red control drops one rule and must change exactly the
named cases.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
from urllib.parse import urlsplit

root = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, root / f'tools/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


shared, ed25519 = load('tlog_policy_verify'), load('ed25519_verify')
raw_file = (root / 'vectors/refusal-parts.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
sources = {}
for path, digest in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    sources[path] = json.loads(data)
add, monitor, subtree = (sources[f'vectors/{name}.json'] for name in ('add-checkpoint', 'monitor-65-signatures', 'subtree-http'))
Refused, need, strict_base64 = shared.Refused, shared.need, shared.strict_base64
SAFE = 2 ** 53 - 1


def key87(name, spki_hex):
    spki = bytes.fromhex(spki_hex)
    assert spki.startswith(shared.SPKI87)
    hint = shared.sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + spki)[:4]
    return hint, (name, None, 'ml-dsa-87', spki[len(shared.SPKI87):])


def signature_lines(note):
    """The text before the empty line, and (name, key ID, rest, line) of each signature line."""
    text, tail = note.split('\n\n', 1)
    found = []
    for line in tail.splitlines(keepends=True):
        name, encoded = line.removeprefix('\u2014 ').removesuffix('\n').split(' ')
        octets = strict_base64(encoded)
        found.append((name, octets[:4], octets[4:], line))
    return text + '\n', found


class Model:
    def __init__(self, drop=None):
        self.drop = drop

    def rule(self, name, condition, code):
        need(self.drop == name or condition, code)

    def prefix(self, text, code):
        """A URL prefix has no user, password, query or fragment, also no empty one."""
        parts = urlsplit(text)
        need(parts.scheme in ('http', 'https') and not parts.username, code)
        self.rule('password', not parts.password, code)
        self.rule('query', '?' not in text, code)
        self.rule('fragment', '#' not in text, code)

    def times(self, case, at, code):
        for value, name in ((case.get('at', at), 'whole time'), (case.get('maxFutureSkew', 30), 'whole skew')):
            self.rule(name, isinstance(value, int), code)
            need(0 <= value <= SAFE, code)

    def add_client(self, case):
        self.prefix(case['prefix'], 'ADD_CHECKPOINT_HTTP_URL')
        self.times(case, subtree['witness']['at'], 'ADD_CHECKPOINT_TIME')
        raise Refused('ADD_CHECKPOINT_REQUEST')  # The request is the text x.

    def subtree_client(self, case):
        self.prefix(case['prefix'], 'SUBTREE_HTTP_URL')
        raise Refused('SUBTREE_REQUEST')  # The request is the text x.

    def monitor_client(self, case):
        self.prefix(case['prefix'], 'MONITOR_HTTP_URL')
        self.times(case, subtree['witness']['at'], 'MONITOR_TIME')
        raise Refused('MONITOR_POLICY')  # There are no log keys.

    def witness_reply(self, case):
        source, = (item for item in add['cases'] if item['id'] == 'add-first-cosign-0-to-7')
        origin, size, node = bytes.fromhex(source['wireUtf8Hex']).decode().split('\n\n', 1)[1].split('\n')[:3]
        hint, key = key87(add['witness']['name'], add['witness']['spkiHex'])
        found = []
        for line in (case['before'] + bytes.fromhex(source['responseUtf8Hex']).decode()).splitlines():
            mark, name, encoded = line.split(' ')
            assert mark == '\u2014' and name == key[0]
            # A line is of the witness if the first eight characters are base64 and give its key ID.
            start = encoded[:8]
            if '*' in start and self.drop == 'base64 of the key ID':
                # A decoder that skips the character finds the key ID.
                assert strict_base64((encoded.replace('*', '')[:4])).hex() == hint[:3].hex()
                raise Refused('ADD_CHECKPOINT_RESPONSE')
            if '*' not in start and strict_base64(start)[:4] == hint:
                found.append(strict_base64(encoded)[4:])
        payload, = found
        need(shared.ml_dsa_verifies(key, origin, int(size), strict_base64(node), payload), 'ADD_CHECKPOINT_SIGNATURE')
        return 'VERIFIED'

    def subtree_checkpoint(self, case):
        self.times(case, subtree['witness']['at'], 'CHECKPOINT_TIME')
        text, lines = signature_lines(bytes.fromhex(subtree['requests']['valid']['utf8Hex']).decode().split('\n\n', 1)[1])
        origin, size, node = text.split('\n')[:3]
        hint, key = key87(subtree['witness']['name'], subtree['witness']['spkiHex'])
        payload, = (rest for name, key_id, rest, _ in lines if (name, key_id) == (key[0], hint))
        assert shared.ml_dsa_verifies(key, origin, int(size), strict_base64(node), payload)
        return f'size {size}'

    def consistency(self, case):
        old, new = int(case['oldSize']), int(case['newSize'])
        # The proof is empty, so the trees have one size and one root.
        return 'ACCEPTED' if case['oldRootHex'] == case['newRootHex'] and (old == new or self.drop == 'order of sizes' and old > new) else 'REFUSED'

    def signed_input(self, case):
        self.rule('order of the range', int(case['start']) <= int(case['end']), 'SUBTREE_CONTEXT')
        return 'ENCODED'

    def tile_path(self, case):
        assert case['level'] == 0 and case['index'] == '0'
        self.rule('whole width', isinstance(case['width'], int), 'TLOG_TILES_PATH')
        need(1 <= case['width'] <= 256, 'TLOG_TILES_PATH')
        return f"tile/0/000.p/{case['width']}"

    def envelope(self, text):
        self.rule('no CR in a note', '\r' not in text, 'CHECKPOINT_ENCODING')
        origin, size, node = text.split('\n')[:3]
        need(shared.name_ok(origin), 'SUBTREE_NAME')
        self.rule('no leading zero', size == '0' or not size.startswith('0'), 'SUBTREE_RANGE')
        assert len(strict_base64(node)) == 32
        return int(size)

    def checkpoint(self, case):
        return f"size {self.envelope(case['text'])}"

    def add_request(self, case):
        self.rule('no CR in a request', '\r' not in case['text'], 'ADD_CHECKPOINT_REQUEST')
        first, note = case['text'].split('\n\n', 1)
        old = first.removeprefix('old ')
        need(old.isdigit(), 'ADD_CHECKPOINT_OLD_SIZE')
        self.envelope(note)
        return f'old size {old}'

    def log_signature(self, case):
        self.rule('name of the log key', shared.name_ok(case['name']), 'CHECKPOINT_LOG_KEY')
        size = self.envelope(case['text'])
        lines = [(name, key_id.hex()) for name, key_id, _, _ in signature_lines(case['text'])[1]]
        need((case['name'], case['keyIDHex']) in lines, 'CHECKPOINT_LOG_SIGNATURE_REQUIRED')
        return f'size {size}'

    def monitor_note(self, case):
        self.rule('last LF', case['note'].endswith('\n'), 'MONITOR_POLICY')
        return 'status 200'

    def publish(self, case):
        text, lines = signature_lines(bytes.fromhex(monitor['monitor65Utf8Hex']).decode())
        origin, size, node = text.split('\n')[:3]
        hint, key = key87(monitor['witnessName'], monitor['witnessSpkiHex'])
        witness, = (line for line in lines if line[:2] == (key[0], hint))
        assert shared.ml_dsa_verifies(key, origin, int(size), strict_base64(node), witness[2])
        logs = [line for line in lines if line is not witness][:case['logs']]
        raws = [bytes.fromhex(spki)[-32:] for spki in monitor['logSpkiHex']]
        assert len(logs) == case['logs'] and all(ed25519.verify(raw, text.encode(), line[2]) for raw, line in zip(raws, logs))
        stored = [logs[0], witness]
        # Listed logs come first, then the witness, up to 64 lines. The new note has the lines of all listed logs.
        joined = [*logs, witness][:64]
        kept = witness not in joined and self.drop != 'the quorum is kept'
        result = stored if kept else joined
        need(witness in result, 'TLOG_POLICY_QUORUM_NOT_MET')
        return f"{'kept' if kept else 'published'}, {len(result)} lines, {'unchanged' if kept else 'changed'}"

    def run(self, case):
        call = {'postAddCheckpoint': self.add_client, 'postSignSubtree': self.subtree_client, 'getMonitorCheckpoint': self.monitor_client, 'witnessReply': self.witness_reply,
                'verifySubtreeCheckpoint': self.subtree_checkpoint, 'verifyConsistency': self.consistency, 'subtreeInput': self.signed_input, 'formatTilePath': self.tile_path,
                'parseCheckpointEnvelope': self.checkpoint, 'parseAddCheckpointRequest': self.add_request, 'assertCheckpointLogSignature': self.log_signature,
                'processMonitorCheckpoint': self.monitor_note, 'publishCheckpoint': self.publish}
        try:
            return call[case['call']](case)
        except Refused as refused:
            return str(refused)


PREFIX = 'refusal-parts-'
cases = {case['id'].removeprefix(PREFIX): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) and all(case['id'].startswith(PREFIX) for case in vector['cases'])
for label, case in cases.items():
    result = Model().run(case['input'])
    assert result == case['expected'], (label, result, case['expected'])

controls = {
    'password': {'add-prefix-with-password-only', 'subtree-prefix-with-password-only', 'monitor-prefix-with-password-only'},
    'query': {'add-prefix-with-query'},
    'fragment': {'add-prefix-with-fragment'},
    'whole time': {'add-time-with-fraction', 'monitor-time-with-fraction', 'subtree-checkpoint-time-with-fraction'},
    'whole skew': {'add-future-skew-with-fraction', 'monitor-future-skew-with-fraction', 'subtree-checkpoint-future-skew-with-fraction'},
    'base64 of the key ID': {'add-reply-with-bad-line-first'},
    'order of sizes': {'consistency-with-larger-old-size'},
    'order of the range': {'signed-input-with-end-before-start'},
    'whole width': {'tile-path-width-with-fraction'},
    'no CR in a note': {'checkpoint-cr-in-origin'},
    'no leading zero': {'checkpoint-size-with-leading-zero'},
    'no CR in a request': {'add-request-cr-after-old-size'},
    'name of the log key': {'log-signature-name-with-space'},
    'last LF': {'monitor-note-without-last-lf'},
    'the quorum is kept': {'publish-64-log-lines-without-space-for-the-witness'},
}
for rule, expected in controls.items():
    model = Model(rule)
    changed = {label for label, case in cases.items() if model.run(case['input']) != case['expected']}
    assert changed == expected, (rule, changed)
print(f'{len(cases)} cases, {len(controls)} red controls')
