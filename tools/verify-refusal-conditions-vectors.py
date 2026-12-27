#!/usr/bin/env python3
"""Independently check vectors/refusal-conditions.json.

Derives the result of each call from the rules of the draft, tlog-proof and signed-note, and
verifies the replies with another ML-DSA library. The merged vectors give the requests and
replies. Each red control drops one rule and must change exactly the named cases.
"""

import hashlib
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
raw_file = (root / 'vectors/refusal-conditions.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
sources = {}
for path, digest in vector['sourceVectors'].items():
    data = (root / path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    sources[path] = json.loads(data)
add, subtree = sources['vectors/add-checkpoint.json'], sources['vectors/subtree-http.json']
Refused, need, strict_base64 = shared.Refused, shared.need, shared.strict_base64
EMPTY = hashlib.sha256(b'').digest()


def valid(source, origin, start, end, node, payload):
    """Check an 8-byte timestamp and a signature by the witness of a merged file."""
    spki = bytes.fromhex(source['witness']['spkiHex'])
    assert spki.startswith(shared.SPKI87)
    key = source['witness']['name'], None, 'ml-dsa-87', spki[len(shared.SPKI87):]
    return shared.ml_dsa_verifies(key, origin.decode(), end, node, payload, start)


class Model:
    def __init__(self, drop=None):
        self.drop = drop

    def rule(self, name, condition, code):
        need(self.drop == name or condition, code)

    def body(self, case, reply):
        body = bytearray(case.get('before', '').encode() + reply + case.get('after', '').encode())
        if 'highBitAt' in case:
            body[case['highBitAt']] |= 0x80
        return bytes(body)

    def post_add_checkpoint(self, case):
        request, = (item for item in add['cases'] if item['id'] == 'add-first-cosign-0-to-7')
        note = bytes.fromhex(request['wireUtf8Hex']).split(b'\n\n', 1)[1]
        origin, size, node = note.split(b'\n')[:3]
        text = self.body(case, bytes.fromhex(request['responseUtf8Hex'])).decode()
        self.rule('whole lines', text.endswith('\n') and '\r' not in text, 'ADD_CHECKPOINT_RESPONSE')
        name, spki = add['witness']['name'], bytes.fromhex(add['witness']['spkiHex'])
        hint = shared.sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + spki)[:4]
        lines = [strict_base64(line.split(' ')[2]) for line in text.split('\n') if line.startswith(f'\u2014 {name} ')]
        payload, = (line for line in lines if line and line[:4] == hint)
        timestamp = int.from_bytes(payload[4:12], 'big')
        need(0 < timestamp <= add['witness']['at'] + 30, 'ADD_CHECKPOINT_RESPONSE_TIME')
        need(valid(add, origin, 0, int(size), strict_base64(node.decode()), payload[4:]), 'ADD_CHECKPOINT_SIGNATURE')
        return 'VERIFIED'

    def post_sign_subtree(self, case):
        text = bytes.fromhex(subtree['requests']['valid']['utf8Hex'])
        head, note = text.split(b'\n\n', 1)
        first, node = head.split(b'\n')[:2]
        start, end = map(int, first.split(b' ')[1:])
        body = self.body(case, bytes.fromhex(subtree['bodies']['success']['utf8Hex']))
        self.rule('seven bits', max(body) < 0x80, 'SUBTREE_RESPONSE_ENCODING')
        signature = strict_base64(bytes(octet & 0x7f for octet in body).decode('ascii').removesuffix('\n'))
        need(valid(subtree, note.split(b'\n')[0], start, end, strict_base64(node.decode()), bytes(8) + signature), 'SUBTREE_SIGNATURE')
        return 'VERIFIED'

    def parse_tlog_proof(self, case):
        lines = case['text'].split('\n')
        assert lines[0] == 'c2sp.org/tlog-proof@v1' and lines[1] == 'index 0'
        self.rule('empty line', '' in lines[:-1], 'TLOG_PROOF_SYNTAX')
        # No checkpoint follows.
        raise Refused('CHECKPOINT_ENCODING')

    def parse_subtree_request(self, case):
        lines = case['text'].split('\n\n', 1)[0].split('\n')
        assert lines[0] == 'subtree 0 1'
        self.rule('root line', len(lines) > 1, 'SUBTREE_BASE64')
        return 'NO ROOT'

    def parse_verifier_key(self, case):
        text = case['text']
        if text.count('+') < 2:
            self.rule('two plus signs', False, 'VERIFIER_KEY')
            data = strict_base64(text)
            need(data, 'VERIFIER_KEY')
            need(data[0] in (1, 6) or data.startswith(shared.PRIVATE), 'VERIFIER_KEY_UNSUPPORTED')
        shared.verifier_key(text.encode(), case['role'])
        return 'PARSED'

    def verify_consistency(self, case):
        assert case['oldSize'] == case['newSize'] == '0'
        old, new = bytes.fromhex(case['oldRootHex']), bytes.fromhex(case['newRootHex'])
        return 'ACCEPTED' if old == new and (self.drop == 'empty root' or old == EMPTY) else 'REFUSED'

    def run(self, case):
        call = {'postAddCheckpoint': self.post_add_checkpoint, 'postSignSubtree': self.post_sign_subtree, 'parseTlogProof': self.parse_tlog_proof,
                'parseSubtreeRequest': self.parse_subtree_request, 'parseVerifierKey': self.parse_verifier_key, 'verifyConsistency': self.verify_consistency}
        try:
            return call[case['call']](case)
        except Refused as refused:
            return str(refused)


PREFIX = 'refusal-conditions-'
cases = {case['id'].removeprefix(PREFIX): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) and all(case['id'].startswith(PREFIX) for case in vector['cases'])
for label, case in cases.items():
    result = Model().run(case['input'])
    assert result == case['expected'], (label, result, case['expected'])

controls = {
    'whole lines': {'witness-reply-with-one-more-character', 'witness-reply-with-cr-in-the-line-of-another-key'},
    'seven bits': {'subtree-reply-with-high-bit-in-first-byte', 'subtree-reply-with-high-bit-in-last-base64-byte'},
    'empty line': {'proof-file-without-empty-line'},
    'root line': {'subtree-request-without-root-line'},
    'two plus signs': {'verifier-key-with-one-plus-sign'},
    'empty root': {'consistency-of-empty-trees-with-one-wrong-root'},
}
for rule, expected in controls.items():
    model = Model(rule)
    changed = {label for label, case in cases.items() if model.run(case['input']) != case['expected']}
    assert changed == expected, (rule, changed)
print(f'{len(cases)} cases, {len(controls)} red controls')
