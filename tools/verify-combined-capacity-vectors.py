"""Independently reconstruct the 64-log maximum-extension request and monitor note."""

import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/combined-capacity.json').read_bytes())
log_source = (root / 'vectors/monitor-65-signatures.json').read_bytes()
witness_source = (root / 'vectors/subtree-live-sign.json').read_bytes()
assert hashlib.sha256(log_source).hexdigest() == vector['sourceLogVectorSha256']
assert hashlib.sha256(witness_source).hexdigest() == vector['sourceWitnessVectorSha256']
log = json.loads(log_source)
witness = json.loads(witness_source)['witness']
spec = importlib.util.spec_from_file_location('ed25519_verify', root / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
sha = lambda value: hashlib.sha256(value).hexdigest()


def check_bytes(value, item):
    assert len(value) == item['bytes'] and sha(value) == item['sha256']


origin = vector['origin'].encode()
assert vector['size'] == 7 and origin == log['origin'].encode()
root_hash = bytes.fromhex(vector['rootHex'])
assert root_hash == bytes.fromhex(log['rootHex'])
base = origin + b'\n7\n' + base64.b64encode(root_hash) + b'\n'
prefix = b'old 0\n\n'
assert vector['baseBodyAscii'].encode() == base and vector['prefixAscii'].encode() == prefix
extension = vector['extensionAscii'].encode() * vector['extensionBytes']
body = base + extension + b'\n'
lines = []
assert len(log['logSpkiHex']) == len(vector['logSignatureHex']) == 64
for spki_hex, signature_hex in zip(log['logSpkiHex'], vector['logSignatureHex']):
    public = bytes.fromhex(spki_hex)[-32:]
    key_id = hashlib.sha256(origin + b'\n\x01' + public).digest()[:4]
    signature = bytes.fromhex(signature_hex)
    assert len(signature) == 64 and ed25519.verify(public, body, signature)
    assert not ed25519.verify(public, body[:-1] + b'y\n', signature)
    line = b'\xe2\x80\x94 ' + origin + b' ' + base64.b64encode(key_id + signature) + b'\n'
    assert len(line) == vector['logLineBytes']
    lines.append(line)
assert len(set(lines)) == 64
request = prefix + body + b'\n' + b''.join(lines)
check_bytes(request, vector['request'])
assert len(request) == 1048576

name = vector['witnessName'].encode()
spki = bytes.fromhex(vector['witnessSpkiHex'])
assert spki == bytes.fromhex(witness['spkiHex']) and len(name) == 255
public = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
at = vector['at']
message = (b'subtree/v1\n\x00' + bytes([len(name)]) + name + at.to_bytes(8, 'big')
           + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big')
           + vector['size'].to_bytes(8, 'big') + root_hash)
response = bytes.fromhex(vector['response']['utf8Hex'])
check_bytes(response, vector['response'])
line_start = b'\xe2\x80\x94 ' + name + b' '
assert response.startswith(line_start) and response.endswith(b'\n')
payload = base64.b64decode(response[len(line_start):-1], validate=True)
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == at
assert len(payload[12:]) == ml_dsa_87.SIGNATURE_SIZE
ml_dsa_87.verify(public, message, payload[12:])
try:
    ml_dsa_87.verify(public, message[:-1] + bytes([message[-1] ^ 1]), payload[12:])
except Exception:
    pass
else:
    raise AssertionError('mutated subtree root accepted')
monitor = body + b'\n' + b''.join(lines) + response
check_bytes(monitor, vector['monitor'])
assert len(monitor) == 1055018 and len(lines) + 1 == 65
too_large_post = prefix + base + extension + b'x\n\n' + b''.join(lines)
check_bytes(too_large_post, vector['tooLargePost'])
assert len(too_large_post) == 1048577
offset = len(base) + len(extension)
assert offset == vector['tooLargeMonitor']['insertionOffset']
too_large_monitor = monitor[:offset] + vector['tooLargeMonitor']['insertionAscii'].encode() + monitor[offset:]
check_bytes(too_large_monitor, vector['tooLargeMonitor'])
assert too_large_monitor.endswith(b'\n') and len(too_large_monitor) == 1055019
assert vector['boundaryCases'] == [
    {'id': 'combined-maximum-post', 'expected': 'HTTP_200'},
    {'id': 'combined-maximum-monitor-get', 'expected': 'VALID'},
    {'id': 'combined-post-over-limit', 'expected': 'HTTP_400'},
    {'id': 'combined-monitor-over-limit', 'expected': 'MONITOR_RESPONSE'},
]
print('independent combined-capacity replay: 64 Ed25519 and one ML-DSA-87 signature verified')
