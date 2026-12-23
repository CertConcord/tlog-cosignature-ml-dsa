"""Independent Python replay of the strict raw UTF-8 request vectors."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent
read = lambda path: (ROOT / path).read_bytes()
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads(read('vectors/raw-utf8-request.json'))
source_bytes = read('vectors/subtree-live-sign.json')
assert sha(source_bytes).hex() == vector['sources']['sourceLiveVectorSha256']
spki = bytes.fromhex(vector['publicSpkiHex'])
assert spki.hex() == json.loads(source_bytes)['witness']['spkiHex']
assert sha(spki).hex() == vector['publicSpkiSha256']
public_key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]

name = vector['name'].encode('utf-8')
origin = vector['origin'].encode('utf-8')
assert name.hex() == vector['nameUtf8Hex'] and name.endswith(b'\xef\xbf\xbd') and name.count(b'\xef\xbf\xbd') == 1
leaf = vector['leafAscii'].encode('ascii')
root = sha(b'\x00' + leaf)
assert root.hex() == vector['rootHex']
stamp = vector['timestamp'].to_bytes(8, 'big')
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki)[:4]
assert hint.hex() == vector['keyHintHex']


def subtree_input(timestamp):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp
            + bytes([len(origin)]) + origin + (0).to_bytes(8, 'big') + (1).to_bytes(8, 'big') + root)


checkpoint_input = subtree_input(stamp)
assert checkpoint_input.hex() == vector['checkpointInputHex']
checkpoint_signature = bytes.fromhex(vector['checkpointSignatureHex'])
assert len(checkpoint_signature) == ml_dsa_87.SIGNATURE_SIZE == 4627
ml_dsa_87.verify(public_key, checkpoint_input, checkpoint_signature)
root64 = base64.b64encode(root)
note = (origin + b'\n1\n' + root64 + b'\n\n' + '— '.encode() + name + b' '
        + base64.b64encode(hint + stamp + checkpoint_signature) + b'\n')
valid = b'subtree 0 1\n' + root64 + b'\n\n' + note

cases = {item['id']: item for item in vector['cases']}
assert list(cases) == ['raw-utf8-valid', 'raw-utf8-invalid-byte', 'raw-utf8-surrogate',
                       'raw-utf8-overlong', 'raw-utf8-truncated', 'raw-utf8-bom']
wires = {}
for item in vector['cases']:
    data = bytes.fromhex(item['bytesHex'])
    assert len(data) == item['bytes'] and sha(data).hex() == item['sha256']
    assert item['expected'] == f"HTTP_{item['status']}"
    wires[item['id']] = data
assert wires['raw-utf8-valid'] == valid
offset = vector['replacedOffset']
assert valid.count(b'\xef\xbf\xbd') == 1 and valid.index(b'\xef\xbf\xbd') == offset
swap = lambda replacement: valid[:offset] + replacement + valid[offset + 3:]
assert wires['raw-utf8-invalid-byte'] == swap(b'\xff')
assert wires['raw-utf8-surrogate'] == swap(b'\xed\xa0\x80')
assert wires['raw-utf8-overlong'] == swap(b'\xe0\x80\x80')
assert wires['raw-utf8-truncated'] == swap(b'\xef\xbf')
assert wires['raw-utf8-bom'] == b'\xef\xbb\xbf' + valid

assert valid.decode('utf-8') == valid.decode('utf-8', errors='strict')
for case_id in ['raw-utf8-invalid-byte', 'raw-utf8-surrogate', 'raw-utf8-overlong', 'raw-utf8-truncated']:
    assert cases[case_id]['status'] == 400
    try:
        wires[case_id].decode('utf-8', errors='strict')
    except UnicodeDecodeError:
        pass
    else:
        raise AssertionError(case_id + ' decoded strictly')
assert wires['raw-utf8-invalid-byte'].decode('utf-8', errors='replace').encode('utf-8') == valid
bom_text = wires['raw-utf8-bom'].decode('utf-8')
assert cases['raw-utf8-bom']['status'] == 400 and bom_text.startswith('﻿') and not bom_text.startswith('subtree ')
assert cases['raw-utf8-valid']['status'] == 200

response = bytes.fromhex(vector['response']['wireAsciiHex'])
assert len(response) == vector['response']['wireBytes'] and sha(response).hex() == vector['response']['wireSha256']
response_input = subtree_input((0).to_bytes(8, 'big'))
assert response_input.hex() == vector['response']['signingInputHex']
assert response.endswith(b'\n') and response.count(b'\n') == 1
response_signature = base64.b64decode(response[:-1], validate=True)
assert len(response_signature) == ml_dsa_87.SIGNATURE_SIZE
ml_dsa_87.verify(public_key, response_input, response_signature)
print(f'independent raw UTF-8 replay: {len(valid)}-byte signed request, {len(cases) - 1} raw-byte rejections and {len(response)}-byte response verified')
