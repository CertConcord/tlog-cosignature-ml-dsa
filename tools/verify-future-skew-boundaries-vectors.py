"""Independent byte and signature replay for exact future-skew arithmetic."""

import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
vector = json.loads((ROOT / 'vectors/future-skew-boundaries.json').read_bytes())
spec = importlib.util.spec_from_file_location('ed25519_verify', ROOT / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
sha = lambda value: hashlib.sha256(value).hexdigest()
for name, digest in [('subtree-live-sign', 'sourceLiveVectorSha256'),
                     ('monitor-checkpoint', 'monitorVectorSha256'), ('add-checkpoint', 'addVectorSha256')]:
    assert sha((ROOT / f'vectors/{name}.json').read_bytes()) == vector['sources'][digest]

add_vector = json.loads((ROOT / 'vectors/add-checkpoint.json').read_bytes())
spki = bytes.fromhex(vector['witness']['spkiHex'])
public_key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
name = vector['witness']['name'].encode()
assert len(public_key) == ml_dsa_87.PUBLIC_KEY_SIZE
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]


def canonical_base64(value):
    decoded = base64.b64decode(value, validate=True)
    assert base64.b64encode(decoded) == value
    return decoded


def checkpoint_parts(note, expected_origin, log_spki):
    body, separator, signatures = note.partition(b'\n\n')
    assert separator == b'\n\n'
    origin, size_text, root_text = body.split(b'\n')
    assert origin == expected_origin and size_text.isdigit()
    size = int(size_text)
    root = canonical_base64(root_text)
    assert len(root) == 32
    lines = signatures.rstrip(b'\n').split(b'\n')
    assert len(lines) >= 1
    first_name, first_payload = lines[0][4:].split(b' ', 1)
    assert lines[0].startswith(b'\xe2\x80\x94 ') and first_name == expected_origin
    payload = canonical_base64(first_payload)
    log_key = log_spki[-32:]
    key_id = hashlib.sha256(expected_origin + b'\n\x01' + log_key).digest()[:4]
    assert payload[:4] == key_id
    assert ed25519.verify(log_key, body + b'\n', payload[4:])
    return size, root, lines[1:]


def verify_line(line, origin, size, root, timestamp):
    assert line.endswith(b'\n')
    label = b'\xe2\x80\x94 ' + name + b' '
    assert line.startswith(label)
    payload = canonical_base64(line[len(label):-1])
    assert payload[:4] == hint and len(payload) == 4 + 8 + 4627
    assert int.from_bytes(payload[4:12], 'big') == timestamp
    message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + payload[4:12]
               + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big')
               + size.to_bytes(8, 'big') + root)
    ml_dsa_87.verify(public_key, message, payload[12:])


request = bytes.fromhex(vector['addRequestHex'])
assert sha(request) == vector['addRequestSha256']
prefix, separator, add_note = request.partition(b'\n\n')
assert separator == b'\n\n' and prefix.startswith(b'old 7\n')
add_origin = add_vector['log']['origin'].encode()
add_size, add_root, _ = checkpoint_parts(add_note, add_origin, bytes.fromhex(add_vector['log']['ed25519SpkiHex']))
monitor_origin = vector['log']['origin'].encode()
assert hashlib.sha256(monitor_origin).hexdigest() + '/checkpoint' == vector['monitorPath']
for case in vector['samples']:
    timestamp = int(case['timestamp'])
    exact_bound = case['at'] + case['maxFutureSkew']
    assert str(exact_bound) == case['exactUpperBound']
    monitor_note = bytes.fromhex(case['monitorNoteHex'])
    add_response = bytes.fromhex(case['addResponseHex'])
    assert sha(monitor_note) == case['monitorNoteSha256']
    assert sha(add_response) == case['addResponseSha256']
    size, root, witness_lines = checkpoint_parts(monitor_note, monitor_origin, bytes.fromhex(vector['log']['ed25519SpkiHex']))
    assert len(witness_lines) == 1
    verify_line(witness_lines[0] + b'\n', monitor_origin, size, root, timestamp)
    verify_line(add_response, add_origin, add_size, add_root, timestamp)
    expected_valid = timestamp <= exact_bound
    assert (case['monitorExpected'] == 'VALID') == expected_valid
    assert (case['addExpected'] == 'VALID') == expected_valid

print(f"independent future-skew replay: {len(vector['samples'])} signed monitor notes and add-checkpoint replies")
