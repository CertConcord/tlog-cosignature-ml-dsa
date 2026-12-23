"""Independent byte replay and signature verification for duplicate log-key admission."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
source = json.loads((root / 'vectors/add-checkpoint.json').read_bytes())
vector = json.loads((root / 'vectors/duplicate-log-key.json').read_bytes())
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
sha = lambda data: hashlib.sha256(data).hexdigest()
raw = lambda name: bytes.fromhex(vector[name + 'Utf8Hex'])

request, response = raw('request'), raw('response')
monitor, duplicate = raw('monitorNote'), raw('duplicateNote')
log_line = raw('logLine')
for field, data in [('request', request), ('response', response), ('logLine', log_line),
                    ('monitorNote', monitor), ('duplicateNote', duplicate)]:
    assert sha(data) == vector[field + 'Sha256'], field
item = next(item for item in source['cases'] if item['id'] == vector['sourceCase'])
assert item['status'] == 200 and item['stateSize'] == 0
assert request == bytes.fromhex(item['wireUtf8Hex']) and response == bytes.fromhex(item['responseUtf8Hex'])
head, marker, note = request.partition(b'\n\n')
assert marker and head == b'old 0' and note.endswith(b'\n')
body, marker, original_log_line = note.partition(b'\n\n')
assert marker and original_log_line == log_line
assert monitor == body + b'\n\n' + log_line + response
assert duplicate == body + b'\n\n' + log_line + log_line + response

line = re.fullmatch(rb'\xe2\x80\x94 ([^\x20\n]+) ([A-Za-z0-9+/=]+)\n', log_line)
assert line and line.group(1) == source['log']['origin'].encode()
log_payload = base64.b64decode(line.group(2), validate=True)
log_spki = bytes.fromhex(source['log']['ed25519SpkiHex'])
log_id = hashlib.sha256(line.group(1) + b'\n\x01' + log_spki[-32:]).digest()[:4]
assert log_payload[:4] == log_id == bytes.fromhex(source['log']['keyIDHex'])
assert ed25519.verify(log_spki[-32:], body + b'\n', log_payload[4:])

witness_line = re.fullmatch(rb'\xe2\x80\x94 ([^\x20\n]+) ([A-Za-z0-9+/=]+)\n', response)
assert witness_line and witness_line.group(1) == source['witness']['name'].encode()
witness_payload = base64.b64decode(witness_line.group(2), validate=True)
witness_spki = bytes.fromhex(source['witness']['spkiHex'])
witness_name = witness_line.group(1)
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + witness_spki).digest()[:4]
assert witness_payload[:4] == hint and len(witness_payload[12:]) == ml_dsa_87.SIGNATURE_SIZE
timestamp = int.from_bytes(witness_payload[4:12], 'big')
assert timestamp == source['witness']['at']
origin, size_text, root_text = body.split(b'\n')
size = int(size_text)
root_hash = base64.b64decode(root_text, validate=True)
assert origin == source['log']['origin'].encode() and root_hash.hex() == source['roots'][str(size)]
message = (b'subtree/v1\n\0' + bytes([len(witness_name)]) + witness_name + timestamp.to_bytes(8, 'big')
           + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + size.to_bytes(8, 'big') + root_hash)
ml_dsa_87.verify(witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, witness_payload[12:])

for case in vector['cases']:
    count = case['trustedKeyCount']
    assert count in (1, 2, 3)
    reconstructed = body + b'\n\n' + b''.join(dict.fromkeys([log_line] * count)) + response
    if case['expected'] == 'VALID':
        assert reconstructed == monitor
        assert len({(line.group(1), log_id), (witness_name, hint)}) == 2
    else:
        assert case['expected'] == 'CHECKPOINT_DUPLICATE_SIGNATURE'
        assert duplicate.count(log_line) == 2

print('independent duplicate-key replay: four cases, exact monitor bytes, Ed25519 and ML-DSA-87 signatures verified')
