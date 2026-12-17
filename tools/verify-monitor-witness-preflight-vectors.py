"""Independently verify the frozen monitor note, signing input and case registry."""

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
vector = json.loads((root / 'vectors/monitor-witness-preflight.json').read_bytes())
source_bytes = (root / vector['source']['path']).read_bytes()
mixed_bytes = (root / vector['mixedSource']['path']).read_bytes()
live_bytes = (root / vector['liveSource']['path']).read_bytes()
sha = lambda data: hashlib.sha256(data).digest()
assert sha(source_bytes).hex() == vector['source']['sha256']
assert sha(mixed_bytes).hex() == vector['mixedSource']['sha256']
assert sha(live_bytes).hex() == vector['liveSource']['sha256']
source = json.loads(source_bytes)
mixed = json.loads(mixed_bytes)
live = json.loads(live_bytes)
note = bytes.fromhex(vector['noteUtf8Hex'])
message = bytes.fromhex(vector['signingInputHex'])
assert note == bytes.fromhex(source['noteUtf8Hex'])
assert len(note) == vector['noteBytes'] == 6408
assert sha(note).hex() == vector['noteSha256']
assert len(message) == vector['signingInputBytes']
assert sha(message).hex() == vector['signingInputSha256']
assert source['origin'] == vector['origin']
assert source['witness']['name'] == vector['witnessName']
assert source['witness']['at'] == vector['at']
assert source['witness']['spkiHex'] == live['witness']['spkiHex'] == vector['witnessSpkiHex']
assert mixed['mlDsa44']['spkiHex'] == vector['mlDsa44SpkiHex']

spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
body, separator, lines = note.decode('utf-8').partition('\n\n')
assert separator == '\n\n'
origin, size_ascii, root64 = body.split('\n')
assert origin == vector['origin']
root_hash = base64.b64decode(root64, validate=True)
assert len(root_hash) == 32
line_pattern = re.compile(r'^— ([^ ]+) ([A-Za-z0-9+/]+=*)$')
lines = [line_pattern.fullmatch(value).groups() for value in lines.rstrip('\n').split('\n')]
assert [name for name, _ in lines] == [origin, vector['witnessName']]
log_payload = base64.b64decode(lines[0][1], validate=True)
witness_payload = base64.b64decode(lines[1][1], validate=True)
log_spki = bytes.fromhex(vector['logSpkiHex'])
assert vector['ed25519SpkiHex'] == vector['logSpkiHex']
log_hint = sha((origin + '\n').encode() + b'\x01' + log_spki[-32:])[:4]
assert log_payload[:4] == log_hint
assert ed25519.verify(log_spki[-32:], (body + '\n').encode(), log_payload[4:])

witness_name = vector['witnessName'].encode()
witness_spki = bytes.fromhex(vector['witnessSpkiHex'])
witness_hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + witness_name + b'\n' + witness_spki)[:4]
assert witness_payload[:4] == witness_hint
timestamp = int.from_bytes(witness_payload[4:12], 'big')
assert timestamp == vector['at']
origin_bytes = origin.encode()
reconstructed = (b'subtree/v1\n\x00' + bytes([len(witness_name)]) + witness_name +
                 witness_payload[4:12] + bytes([len(origin_bytes)]) + origin_bytes +
                 (0).to_bytes(8, 'big') + int(size_ascii).to_bytes(8, 'big') + root_hash)
assert reconstructed == message
assert len(witness_payload[12:]) == ml_dsa_87.SIGNATURE_SIZE
ml_dsa_87.verify(witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, witness_payload[12:])

cases = vector['cases']
assert len(cases) == len({item['id'] for item in cases}) == 17
assert sum(item['expected'] == 'VALID' for item in cases) == 3
assert sum(item['expected'] == 'HTTP_404' for item in cases) == 2
assert sum(item['expected'] == 'NOTE_KEY_SCHEME' for item in cases) == 7
assert sum(item['requests'] for item in cases) == 6
# A verify-only ML-DSA-44 witness key is admitted under its C2SP 0x06 key ID. The
# ML-DSA-87 monitor record carries no line under that ID, so the GET fails after reading.
mixed_44 = bytes.fromhex(vector['mlDsa44SpkiHex'])
assert mixed_44[:22] == bytes.fromhex('30820532300b06096086480165030403110382052100') and len(mixed_44) == 22 + 1312
id_44 = sha(witness_name + b'\n' + b'\x06' + mixed_44[22:])[:4]
assert id_44 != witness_hint
[case_44] = [item for item in cases if item['key'] == 'ml-dsa-44']
assert case_44['expected'] == 'MONITOR_WITNESS_SIGNATURE' and case_44['requests'] == 1
assert all(item['requests'] == 1 for item in cases if item['expected'] in ('VALID', 'HTTP_404', 'MONITOR_WITNESS_SIGNATURE'))
assert all(item['requests'] == 0 for item in cases if item['expected'] not in ('VALID', 'HTTP_404', 'MONITOR_WITNESS_SIGNATURE'))
print(f"Verified {len(note)} original monitor bytes, Ed25519 and ML-DSA-87 signatures, "
      f"the reconstructed {len(message)}-byte signing input, and expectations for 17 Node cases.")
