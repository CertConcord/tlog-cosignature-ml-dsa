"""Independently reconstruct extension-bearing checkpoint wires and verify signatures."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

sys.dont_write_bytecode = True
root_path = Path(__file__).resolve().parent.parent
vector = json.loads((root_path / 'vectors/checkpoint-extensions.json').read_bytes())
source = (root_path / 'vectors/subtree-live-sign.json').read_bytes()
sha = lambda value: hashlib.sha256(value).hexdigest()
assert sha(source) == vector['sourceLiveVectorSha256']
spec = importlib.util.spec_from_file_location('ed25519_verify', root_path / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)


def raw(item):
    value = bytes.fromhex(item['utf8Hex'])
    assert len(value) == item['bytes'] and sha(value) == item['sha256']
    return value


origin = vector['log']['origin'].encode()
log_spki = bytes.fromhex(vector['log']['spkiHex'])
log_pk = log_spki[-32:]
log_id = hashlib.sha256(origin + b'\n\x01' + log_pk).digest()[:4]
assert log_id.hex() == vector['log']['keyIDHex']
root = hashlib.sha256(b'\x00extension-leaf').digest()
assert root.hex() == vector['rootHex']
spki = bytes.fromhex(vector['witness']['spkiHex'])
public_key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
at = vector['witness']['at']
base = origin + b'\n1\n' + base64.b64encode(root) + b'\n'
prefix = b'old 0\n\n'
line_re = re.compile(rb'\xe2\x80\x94 ([^ ]+) ([A-Za-z0-9+/=]+)\n')


def signing_input(name, timestamp):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big')
            + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big')
            + (1).to_bytes(8, 'big') + root)


def check_exchange(item, name):
    body = base + b''.join(line.encode('utf-8') + b'\n' for line in item['extensions'])
    log_signature = bytes.fromhex(item['logSignatureHex'])
    assert len(log_signature) == 64
    assert ed25519.verify(log_pk, body, log_signature)
    log_line = b'\xe2\x80\x94 ' + origin + b' ' + base64.b64encode(log_id + log_signature) + b'\n'
    request = prefix + body + b'\n' + log_line
    if item['id'] == 'extension-tampered-log-signature':
        request = request.replace(b'opaque: v1', b'opaque: v2')
        assert not ed25519.verify(log_pk, body.replace(b'opaque: v1', b'opaque: v2'), log_signature)
    assert request == raw(item['request'])
    if item['expected'] == 'HTTP_403':
        assert item['signCalls'] == 0
        return request, None
    assert item['expected'] == 'HTTP_200' and item['signCalls'] == 1
    message = signing_input(name, at)
    assert message == raw(item['signingInput'])
    response = raw(item['response'])
    match = line_re.fullmatch(response)
    assert match and match.group(1) == name
    payload = base64.b64decode(match.group(2), validate=True)
    hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
    assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == at
    ml_dsa_87.verify(public_key, message, payload[12:])
    monitor = body + b'\n' + log_line + response
    assert monitor == raw(item['monitor'])
    return request, response


small = {}
for case in vector['cases']:
    small[case['id']] = check_exchange(case, vector['witness']['name'].encode())
assert len({case['signingInput']['sha256'] for case in vector['cases'] if case['expected'] == 'HTTP_200'}) == 1

subtree = vector['subtree']
subtree_message = signing_input(vector['witness']['name'].encode(), 0)
assert subtree_message == raw(subtree['signingInput'])
signature = bytes.fromhex(subtree['signatureHex'])
assert len(signature) == ml_dsa_87.SIGNATURE_SIZE
ml_dsa_87.verify(public_key, subtree_message, signature)
assert raw(subtree['response']) == base64.b64encode(signature) + b'\n'
for i, entry in enumerate(subtree['cases']):
    source_case = vector['cases'][1] if i == 0 else vector['cases'][3]
    source_request = raw(source_case['request'])
    note = source_request[len(prefix):].partition(b'\n\n')[0] + b'\n\n' + raw(vector['cases'][1]['response'])
    assert note == raw(entry['checkpoint'])
    wire = b'subtree 0 1\n' + base64.b64encode(root) + b'\n\n' + note
    assert wire == raw(entry['request'])
assert subtree['cases'][0]['request']['sha256'] != subtree['cases'][1]['request']['sha256']

large = vector['large']
extension = large['extensionAscii'].encode() * large['extensionBytes']
body = large['baseBodyAscii'].encode() + extension + b'\n'
assert large['baseBodyAscii'].encode() == base
log_signature = bytes.fromhex(large['logSignatureHex'])
assert ed25519.verify(log_pk, body, log_signature)
log_line = b'\xe2\x80\x94 ' + origin + b' ' + base64.b64encode(log_id + log_signature) + b'\n'
request = large['prefixAscii'].encode() + body + b'\n' + log_line
assert len(request) == large['request']['bytes'] == vector['bounds']['postBytes']
assert sha(request) == large['request']['sha256']
name = large['witnessName'].encode()
assert len(name) == 255
message = signing_input(name, at)
assert message == raw(large['signingInput'])
response = raw(large['response'])
match = line_re.fullmatch(response)
assert match and match.group(1) == name
payload = base64.b64decode(match.group(2), validate=True)
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]
assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == at
ml_dsa_87.verify(public_key, message, payload[12:])
monitor = body + b'\n' + log_line + response
assert len(monitor) == large['monitor']['bytes'] and sha(monitor) == large['monitor']['sha256']
assert len(monitor) == vector['bounds']['postBytes'] - vector['bounds']['minimalPostPrefixBytes'] + vector['bounds']['witnessLineBytes'] == vector['bounds']['maxMonitorBytes'] == 1055018
assert len(response) == vector['bounds']['witnessLineBytes'] == 4 + 255 + 1 + 6188 + 1
insert_at = len(base) + large['extensionBytes']
assert insert_at == large['overLimit']['insertionOffset']
assert monitor[insert_at:insert_at + 1] == b'\n'
over = monitor[:insert_at] + large['overLimit']['insertionAscii'].encode() + monitor[insert_at:]
assert len(over) == large['overLimit']['bytes'] and sha(over) == large['overLimit']['sha256']
assert over.endswith(b'\n') and over[len(base):insert_at + 1] == extension + b'x'
assert vector['boundaryCases'] == [
    {'id': 'extension-maximum-post', 'expected': 'HTTP_200'},
    {'id': 'extension-maximum-monitor-get', 'expected': 'VALID'},
    {'id': 'extension-post-over-limit', 'expected': 'HTTP_400'},
    {'id': 'extension-monitor-over-limit', 'expected': 'MONITOR_RESPONSE'},
]
print('independent extension replay: 4 request outcomes, 2 subtree wires, maximum POST/GET bytes and both signatures verified')
