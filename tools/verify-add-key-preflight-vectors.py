"""Independently reconstruct the fixed add-checkpoint and colliding log-key bytes."""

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
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
sha = lambda value: hashlib.sha256(value).digest()
wire = lambda value: bytes.fromhex(value)
preflight = json.loads((root / 'vectors/add-witness-preflight.json').read_bytes())
collision = json.loads((root / 'vectors/log-key-collision.json').read_bytes())
source_bytes = (root / preflight['source']['path']).read_bytes()
mixed_bytes = (root / preflight['mixedSource']['path']).read_bytes()
live_bytes = (root / preflight['liveSource']['path']).read_bytes()
policy_bytes = (root / preflight['policySource']['path']).read_bytes()
assert sha(source_bytes).hex() == preflight['source']['sha256']
assert sha(mixed_bytes).hex() == preflight['mixedSource']['sha256']
assert sha(live_bytes).hex() == preflight['liveSource']['sha256']
assert sha(policy_bytes).hex() == preflight['policySource']['sha256']
source = json.loads(source_bytes)
mixed = json.loads(mixed_bytes)
case = next(item for item in source['cases'] if item['id'] == preflight['source']['caseId'])
request = wire(preflight['requestUtf8Hex'])
response = wire(preflight['responseUtf8Hex'])
monitor_note = wire(preflight['monitorNoteUtf8Hex'])
message = wire(preflight['signingInputHex'])
assert request == wire(case['wireUtf8Hex']) and response == wire(case['responseUtf8Hex'])
for value, length, digest in ((request, preflight['requestBytes'], preflight['requestSha256']),
                              (response, preflight['responseBytes'], preflight['responseSha256']),
                              (message, preflight['signingInputBytes'], preflight['signingInputSha256'])):
    assert len(value) == length and sha(value).hex() == digest
assert monitor_note == request[7:] + response
assert len(monitor_note) == preflight['monitorNoteBytes']
assert sha(monitor_note).hex() == preflight['monitorNoteSha256']
assert monitor_note == wire(json.loads(policy_bytes)['monitorNoteUtf8Hex'])
assert preflight['keys']['validSpkiHex'] == source['witness']['spkiHex']
assert preflight['keys']['ed25519SpkiHex'] == source['log']['ed25519SpkiHex']
assert preflight['keys']['mlDsa44SpkiHex'] == mixed['mlDsa44']['spkiHex']

prefix, note = request.split(b'\n\n', 1)
assert prefix == b'old 0'
body, signatures = note.split(b'\n\n', 1)
origin, size_ascii, root_b64 = body.split(b'\n', 2)
assert origin.decode() == preflight['origin'] and int(size_ascii) == 7
root_hash = base64.b64decode(root_b64, validate=True)
assert len(root_hash) == 32
line = signatures.removesuffix(b'\n')
name, payload_b64 = re.fullmatch('— (.+) (.+)'.encode(), line).groups()
assert name == origin
log_payload = base64.b64decode(payload_b64, validate=True)
log_spki = wire(preflight['logSpkiHex'])
log_id = sha(origin + b'\n' + b'\x01' + log_spki[-32:])[:4]
assert log_payload[:4] == log_id
assert ed25519.verify(log_spki[-32:], body + b'\n', log_payload[4:])

witness_name = preflight['witnessName'].encode()
at = preflight['at']
reconstructed = (b'subtree/v1\n\x00' + bytes([len(witness_name)]) + witness_name +
                 at.to_bytes(8, 'big') + bytes([len(origin)]) + origin +
                 (0).to_bytes(8, 'big') + int(size_ascii).to_bytes(8, 'big') + root_hash)
assert reconstructed == message
response_name, response_b64 = re.fullmatch('— (.+) (.+)'.encode(), response.removesuffix(b'\n')).groups()
assert response_name == witness_name
payload = base64.b64decode(response_b64, validate=True)
spki = wire(preflight['keys']['validSpkiHex'])
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + spki)[:4]
assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == at
assert len(payload[12:]) == ml_dsa_87.SIGNATURE_SIZE
ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, payload[12:])
assert len(preflight['cases']) == 16
for item in preflight['cases']:
    assert item['entry'] in ('text', 'raw')
    assert (item['expected'], item['signerCalls']) == (('VALID', 1) if item['key'] in ('valid', 'private')
                                                     else ('NOTE_KEY_SCHEME', 0))

collision_body = wire(collision['bodyHex'])
collision_signature = wire(collision['signatureHex'])
collision_note = wire(collision['noteUtf8Hex'])
collision_request = wire(collision['requestUtf8Hex'])
assert collision_request == b'old 0\n\n' + collision_note
assert len(collision_note) == collision['noteBytes'] and sha(collision_note).hex() == collision['noteSha256']
assert len(collision_request) == collision['requestBytes'] and sha(collision_request).hex() == collision['requestSha256']
collision_id = wire(collision['keyIdHex'])
assert collision_note == collision_body + b'\n' + ('— ' + collision['origin'] + ' ').encode() + base64.b64encode(collision_id + collision_signature) + b'\n'
verified = []
for item in collision['spkiHex']:
    public = wire(item)
    assert sha(collision['origin'].encode() + b'\n\x01' + public[-32:])[:4] == collision_id
    verified.append(ed25519.verify(public[-32:], collision_body, collision_signature))
assert verified == [index == collision['signerIndex'] for index in range(2)]
assert sha((root / 'vectors/add-checkpoint.json').read_bytes()).hex() == collision['sources']['addCheckpointSha256']
assert sha((root / 'vectors/subtree-live-sign.json').read_bytes()).hex() == collision['sources']['liveSignerSha256']
collision_response = wire(collision['responseUtf8Hex'])
collision_monitor = wire(collision['monitorNoteUtf8Hex'])
collision_message = wire(collision['signingInputHex'])
collision_witness_signature = wire(collision['witnessSignatureHex'])
for value, length, digest in ((collision_response, collision['responseBytes'], collision['responseSha256']),
                              (collision_monitor, collision['monitorNoteBytes'], collision['monitorNoteSha256']),
                              (collision_message, collision['signingInputBytes'], collision['signingInputSha256'])):
    assert len(value) == length and sha(value).hex() == digest
collision_origin = collision['origin'].encode()
collision_name = collision['witness']['name'].encode()
collision_at = collision['witness']['at']
collision_root = base64.b64decode(collision_body.split(b'\n')[2], validate=True)
assert collision_root == sha(b'')
reconstructed_collision_message = (b'subtree/v1\n\x00' + bytes([len(collision_name)]) + collision_name +
                                   collision_at.to_bytes(8, 'big') + bytes([len(collision_origin)]) +
                                   collision_origin + (0).to_bytes(8, 'big') * 2 + collision_root)
assert reconstructed_collision_message == collision_message
collision_witness_spki = wire(collision['witness']['spkiHex'])
ml_dsa_87.verify(collision_witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], collision_message,
                 collision_witness_signature)
name, payload_b64 = re.fullmatch('— (.+) (.+)'.encode(), collision_response.removesuffix(b'\n')).groups()
payload = base64.b64decode(payload_b64, validate=True)
collision_hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + collision_name + b'\n' + collision_witness_spki)[:4]
assert name == collision_name and payload[:4] == collision_hint
assert int.from_bytes(payload[4:12], 'big') == collision_at
assert payload[12:] == collision_witness_signature
assert collision_monitor == collision_body + b'\n' + collision_note.split(b'\n\n', 1)[1] + collision_response
assert len(collision['cases']) == 3
for item in collision['cases']:
    selected = [verified[index] for index in item['keys']]
    expected = 'VALID' if all(selected) and selected else 'HTTP_403'
    assert item['expected'] == expected and item['signerCalls'] == (1 if expected == 'VALID' else 0)

print('Verified 3 source byte strings, the frozen 206-byte request, 6,218-byte response, '
      'Ed25519 and ML-DSA-87 signatures, the 196-byte collision request and signed response, '
      'the 6,417-byte monitor note, and expectations for 19 Node cases.')
