#!/usr/bin/env python3
"""Independently check vectors/tlog-policy-mldsa87-log.json.

Rebuilds each checkpoint, derives its result with tools/tlog_policy_verify.py, and checks
that the signature is correct for the bytes that the case names. The library has no context
parameter, so the signature with a context is only shown to fail without one.
"""

import base64
import hashlib
import json
from pathlib import Path

from tlog_policy_verify import LIB, PRIVATE, Refused, check_note, parse_policy

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/tlog-policy-mldsa87-log.json').read_bytes())
origin, size, node = vector['origin'], int(vector['size']), bytes.fromhex(vector['rootHex'])
spki = bytes.fromhex(vector['spkiHex'])
raw = spki[-2592:]
key_id = lambda material: hashlib.sha256(origin.encode() + b'\n' + PRIVATE + material).digest()[:4].hex()
assert vector['keyIDs'] == {'log': key_id(raw), 'spki': key_id(spki)}
policy = parse_policy(f"log {vector['vkey']}\nquorum none\n".encode())
assert policy[0][0][3] == raw
body = f'{origin}\n{size}\n{base64.b64encode(node).decode()}\n'
u64 = lambda value: int(value).to_bytes(8, 'big')
text = lambda value: bytes([len(value.encode())]) + value.encode()


def signs(message, signature):
    try:
        LIB['ml-dsa-87'].verify(raw, message, signature)
        return True
    except Exception:
        return False


found = {}
for case in vector['cases']:
    line, signed = case['line'], case['line']['signed']
    signature = base64.b64decode(line['signature'], validate=True)
    data = bytes.fromhex(vector['keyIDs'][line['keyID']]) + u64(line['timestamp']) + signature
    note = f'{body}\n\u2014 {origin} {base64.b64encode(data).decode()}\n'
    assert hashlib.sha256(note.encode()).hexdigest() == case['noteSha256'], case['id']
    try:
        outcome = check_note(note, policy, {'at': vector['at'], 'maxFutureSkew': vector['maxFutureSkew']})[0]
    except Refused as error:
        outcome = str(error)
    assert outcome == case['expected'], (case['id'], outcome)
    message = body.encode() if signed.get('noteText') else (
        b'subtree/v1\n\0' + text(signed.get('name', origin)) + u64(line['timestamp']) + text(signed.get('origin', origin))
        + u64(signed.get('start', 0)) + u64(size) + node)
    assert signs(message, signature) == ('contextHex' not in signed), case['id']
    found[outcome] = found.get(outcome, 0) + 1
assert found == {'VALID': 2, 'TLOG_POLICY_LOG_SIGNATURE': 6, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED': 1}
print('tlog-policy-mldsa87-log vectors verified', found)
