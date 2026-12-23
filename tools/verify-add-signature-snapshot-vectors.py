"""Independent byte and signature replay of add-checkpoint emission snapshots."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
vector = json.loads((root / 'vectors/add-signature-snapshot.json').read_bytes())
source_bytes = (root / vector['source']['path']).read_bytes()
source = json.loads(source_bytes)
sha = lambda value: hashlib.sha256(value).hexdigest()
assert sha(source_bytes) == vector['source']['sha256']
frozen = next(item for item in source['cases'] if item['id'] == vector['source']['caseId'])


def checked(hex_value, length, digest):
    value = bytes.fromhex(hex_value)
    assert len(value) == length and sha(value) == digest
    return value


request = checked(vector['requestUtf8Hex'], vector['requestBytes'], vector['requestSha256'])
response = checked(vector['responseUtf8Hex'], vector['responseBytes'], vector['responseSha256'])
monitor = checked(vector['monitorNoteUtf8Hex'], vector['monitorNoteBytes'], vector['monitorNoteSha256'])
invalid = checked(vector['invalidResponseUtf8Hex'], vector['invalidResponseBytes'], vector['invalidResponseSha256'])
assert request == bytes.fromhex(frozen['wireUtf8Hex'])
assert response == bytes.fromhex(frozen['responseUtf8Hex'])
assert request.startswith(b'old 0\n\n') and monitor == request[7:] + response
assert vector['origin'] == source['log']['origin']
assert vector['rootHex'] == source['roots']['7']

checkpoint = request[7:]
body, separator, signature_line = checkpoint.partition(b'\n\n')
assert separator and body.endswith(b'\n') is False
body += b'\n'
line = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)\n', signature_line.decode('utf-8'))
assert line and line.group(1) == vector['origin']
log_payload = base64.b64decode(line.group(2), validate=True)
log_spki = bytes.fromhex(vector['logSpkiHex'])
log_id = hashlib.sha256(vector['origin'].encode() + b'\n\x01' + log_spki[-32:]).digest()[:4]
assert log_payload[:4] == log_id and len(log_payload[4:]) == 64
assert ed25519.verify(log_spki[-32:], body, log_payload[4:])

response_line = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)\n', response.decode('utf-8'))
invalid_line = re.fullmatch(r'— (\S+) ([A-Za-z0-9+/=]+)\n', invalid.decode('utf-8'))
assert response_line and invalid_line and response_line.group(1) == invalid_line.group(1) == vector['witness']['name']
payload = base64.b64decode(response_line.group(2), validate=True)
invalid_payload = base64.b64decode(invalid_line.group(2), validate=True)
witness_name = vector['witness']['name'].encode()
witness_spki = bytes.fromhex(vector['witness']['spkiHex'])
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + witness_spki).digest()[:4]
at = vector['witness']['at']
assert payload[:4] == invalid_payload[:4] == hint
assert payload[4:12] == invalid_payload[4:12] == at.to_bytes(8, 'big')
assert len(payload[12:]) == len(invalid_payload[12:]) == ml_dsa_87.SIGNATURE_SIZE
assert sha(payload[12:]) == vector['nativeSignatureSha256']
assert sha(invalid_payload[12:]) == vector['invalidSignatureSha256']
assert invalid_payload[12:] == bytes(ml_dsa_87.SIGNATURE_SIZE)
root_hash = bytes.fromhex(vector['rootHex'])
origin = vector['origin'].encode()
message = (b'subtree/v1\n\0' + bytes([len(witness_name)]) + witness_name + at.to_bytes(8, 'big')
           + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + (7).to_bytes(8, 'big') + root_hash)
public = witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
ml_dsa_87.verify(public, message, payload[12:])
try:
    ml_dsa_87.verify(public, message, invalid_payload[12:])
except ValueError:
    pass
else:
    raise AssertionError('the altered signature verified')
assert [case['expected'] for case in vector['cases']] == [
    'HTTP_200', 'HTTP_200', 'ADD_CHECKPOINT_SIGNER_SIGNATURE', 'ADD_CHECKPOINT_SIGNER_SIGNATURE',
    'HTTP_200', 'ADD_CHECKPOINT_SIGNER_SIGNATURE']
assert [case['kind'] for case in vector['cases']][-2:] == ['growing-offset', 'shrinking-offset']
assert all(case['signerCalls'] == 1 for case in vector['cases'])
print('add-checkpoint signature snapshots: request, response, monitor and negative signature verified')
