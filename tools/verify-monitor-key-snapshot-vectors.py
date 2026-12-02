"""Independently verify the signed monitor bytes and initial trust decisions."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
vector = json.loads((root / 'vectors/monitor-key-snapshot.json').read_bytes())
source_bytes = (root / vector['source']['path']).read_bytes()
source = json.loads(source_bytes)
note = bytes.fromhex(vector['noteUtf8Hex'])
sha = lambda data: hashlib.sha256(data).digest()
assert sha(source_bytes).hex() == vector['source']['sha256']
assert note == bytes.fromhex(source['exchanges'][-1]['monitorNoteUtf8Hex'])
assert len(note) == vector['noteBytes'] and sha(note).hex() == vector['noteSha256']

spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)

body, separator, lines = note.decode('utf-8').partition('\n\n')
assert separator == '\n\n'
origin, size, root64 = body.split('\n')
assert origin == vector['origin']
root_hash = base64.b64decode(root64, validate=True)
assert len(root_hash) == 32
line = re.compile(r'^— ([^ ]+) ([A-Za-z0-9+/]+=*)$')
parsed = [line.fullmatch(value).groups() for value in lines.rstrip('\n').split('\n')]
assert [name for name, _ in parsed] == [origin, vector['witness']['name']]
log_signature = base64.b64decode(parsed[0][1], validate=True)
witness_signature = base64.b64decode(parsed[1][1], validate=True)
correct_spki = bytes.fromhex(vector['correctLogSpkiHex'])
wrong_spki = bytes.fromhex(vector['wrongLogSpkiHex'])
assert len(correct_spki) == len(wrong_spki) == 44
key_id = lambda spki: sha((origin + '\n').encode('utf-8') + b'\x01' + spki[-32:])[:4]
assert key_id(correct_spki).hex() == vector['logKeyIDHex'] == log_signature[:4].hex()
assert key_id(wrong_spki) != log_signature[:4]
assert ed25519.verify(correct_spki[-32:], (body + '\n').encode('utf-8'), log_signature[4:])
assert not ed25519.verify(wrong_spki[-32:], (body + '\n').encode('utf-8'), log_signature[4:])

witness_name = vector['witness']['name'].encode('utf-8')
witness_spki = bytes.fromhex(vector['witness']['spkiHex'])
witness_hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + witness_spki)[:4]
assert witness_signature[:4] == witness_hint
assert int.from_bytes(witness_signature[4:12], 'big') == vector['witness']['at']
message = (b'subtree/v1\n\0' + bytes([len(witness_name)]) + witness_name + witness_signature[4:12]
           + bytes([len(origin.encode('utf-8'))]) + origin.encode('utf-8')
           + (0).to_bytes(8, 'big') + int(size).to_bytes(8, 'big') + root_hash)
ml_dsa_87.verify(witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, witness_signature[12:])

for case in vector['cases']:
    initial = case['initial']
    if not initial or 'invalid' in initial or 'revoked' in initial:
        expected = 'MONITOR_POLICY'
        requests = 0
    else:
        requests = 1
        expected = ('HTTP_404' if case['expected'] == 'HTTP_404' else
                    'VALID' if 'correct' in initial else 'MONITOR_LOG_SIGNATURE')
    assert (expected, requests) == (case['expected'], case['requests']), case['id']
assert len({case['id'] for case in vector['cases']}) == len(vector['cases']) == 12
print(f"independent monitor trust snapshot: {len(note)} signed note bytes, 12 policy cases")
