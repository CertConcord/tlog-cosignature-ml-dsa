"""Independently verify exact add-checkpoint policy wires and signatures."""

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
vector = json.loads((root / 'vectors/add-log-key-policy.json').read_bytes())
source_bytes = (root / vector['source']['path']).read_bytes()
source = json.loads(source_bytes)
sha = lambda data: hashlib.sha256(data).digest()
assert sha(source_bytes).hex() == vector['source']['sha256']
frozen = next(item for item in source['cases'] if item['id'] == vector['source']['caseId'])
request = bytes.fromhex(vector['requestUtf8Hex'])
damaged = bytes.fromhex(vector['tamperedRequestUtf8Hex'])
malformed = bytes.fromhex(vector['malformedRequestUtf8Hex'])
response = bytes.fromhex(vector['responseUtf8Hex'])
note = bytes.fromhex(vector['monitorNoteUtf8Hex'])
assert request == bytes.fromhex(frozen['wireUtf8Hex'])
assert response == bytes.fromhex(frozen['responseUtf8Hex'])
for data, length, digest in ((request, vector['requestBytes'], vector['requestSha256']),
                             (response, vector['responseBytes'], vector['responseSha256']),
                             (note, vector['monitorNoteBytes'], vector['monitorNoteSha256'])):
    assert len(data) == length and sha(data).hex() == digest
assert len(damaged) == len(request) and sha(damaged).hex() == vector['tamperedRequestSha256']
assert len(malformed) == len(request) + 1 and sha(malformed).hex() == vector['malformedRequestSha256']
assert malformed.replace(b'old 00\n\n', b'old 0\n\n', 1) == request

spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
line = re.compile(r'^— ([^ ]+) ([A-Za-z0-9+/]+=*)$')


def parsed_request(data):
    old, separator, checkpoint = data.decode('utf-8').partition('\n\n')
    assert old == 'old 0' and separator
    body, separator, signatures = checkpoint.partition('\n\n')
    assert separator and signatures.endswith('\n')
    origin, size, root64 = body.split('\n')
    signed_line = line.fullmatch(signatures[:-1])
    assert signed_line and signed_line[1] == origin
    return origin, size, base64.b64decode(root64, validate=True), (body + '\n').encode(), base64.b64decode(signed_line[2], validate=True), signed_line.group()


origin, size, root_hash, log_message, log_payload, log_line = parsed_request(request)
tampered_origin, tampered_size, tampered_root, tampered_message, tampered_payload, _ = parsed_request(damaged)
assert origin == vector['origin'] == tampered_origin
assert size == tampered_size == '7' and root_hash == tampered_root
assert log_message == tampered_message and len(root_hash) == 32
native_spki = bytes.fromhex(vector['nativeLogSpkiHex'])
other_spki = bytes.fromhex(vector['otherLogSpkiHex'])
assert len(native_spki) == len(other_spki) == 44
key_id = lambda spki: sha((origin + '\n').encode() + b'\x01' + spki[-32:])[:4]
assert key_id(native_spki) == log_payload[:4] == tampered_payload[:4]
assert key_id(other_spki) != log_payload[:4]
assert log_payload[:-1] == tampered_payload[:-1] and log_payload[-1] != tampered_payload[-1]
assert ed25519.verify(native_spki[-32:], log_message, log_payload[4:])
assert not ed25519.verify(native_spki[-32:], log_message, tampered_payload[4:])
assert not ed25519.verify(other_spki[-32:], log_message, log_payload[4:])

witness_line = line.fullmatch(response.decode('utf-8').rstrip('\n'))
assert witness_line and witness_line[1] == vector['witness']['name']
payload = base64.b64decode(witness_line[2], validate=True)
witness_spki = bytes.fromhex(vector['witness']['spkiHex'])
name = vector['witness']['name'].encode()
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + witness_spki)[:4]
assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == vector['witness']['at']
message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + payload[4:12]
           + bytes([len(origin.encode())]) + origin.encode()
           + (0).to_bytes(8, 'big') + int(size).to_bytes(8, 'big') + root_hash)
ml_dsa_87.verify(witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, payload[12:])
assert note == log_message + b'\n' + (log_line + '\n').encode() + response

for case in vector['cases']:
    if case['policy'] in ('shaped', 'revoked', 'empty'):
        expected, signs = 'ADD_CHECKPOINT_POLICY', 0
    elif case['policy'] == 'unknown':
        expected, signs = 'HTTP_404', 0
    elif case['wire'] == 'malformed':
        expected, signs = 'HTTP_400', 0
    elif case['policy'] == 'other' or case['wire'] == 'tampered':
        expected, signs = 'HTTP_403', 0
    else:
        expected, signs = 'VALID', 1
    assert (case['expected'], case['signerCalls']) == (expected, signs), case['id']
assert len({case['id'] for case in vector['cases']}) == len(vector['cases']) == 11
print(f"independent add-checkpoint policy replay: {len(request)} request bytes, "
      f"{len(response)} response bytes, {len(note)} monitor bytes, 11 cases")
