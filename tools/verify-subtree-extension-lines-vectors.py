#!/usr/bin/env python3
"""Independently check vectors/subtree-extension-lines.json.

Each request carries one checkpoint with one ML-DSA-87 witness cosignature over
CosignedSubtree (name, timestamp, origin, [0, size), root). That input has no
place for extension lines, so the same cosignature verifies with and without
the extension line. The subtree gates refuse a checkpoint carrying any extension
line before signing or sending; the extension-free request is accepted.
"""

import base64
import hashlib
import json
import re
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
sha = lambda data: hashlib.sha256(data).hexdigest()
vector_bytes = (root / 'vectors/subtree-extension-lines.json').read_bytes()
vector = json.loads(vector_bytes)
source_bytes = (root / vector['source']['vector']).read_bytes()
assert sha(source_bytes) == vector['source']['sha256']
source = json.loads(source_bytes)
assert vector['witness']['spkiHex'] == source['witness']['spkiHex'] and vector['origin'] == source['log']['origin']
spki = bytes.fromhex(vector['witness']['spkiHex'])
assert spki[:22] == bytes.fromhex('30820a32300b060960864801650304031303820a2100') and len(spki) == 22 + 2592
public_key = spki[22:]
name = vector['witness']['name'].encode()
origin = vector['origin'].encode()
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki).digest()[:4]


def cosigned_subtree(timestamp, start, end, node):
    return (b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big')
            + bytes([len(origin)]) + origin + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + node)


def verifies(message, signature):
    try:
        ml_dsa_87.verify(public_key, message, signature)
        return True
    except Exception:
        return False


requests = {}
for request_id, item in vector['requests'].items():
    data = bytes.fromhex(item['utf8Hex'])
    assert len(data) == item['bytes'] and sha(data) == item['sha256']
    requests[request_id] = data.decode('utf-8')
assert sorted(requests) == ['extension-v1', 'extension-v2', 'without-extension']
assert sorted(case['request']['sha256'] for case in source['subtree']['cases']) == sorted(
    vector['requests'][key]['sha256'] for key in ('extension-v1', 'extension-v2'))

facts = {}
for request_id, text in requests.items():
    match = re.fullmatch(r'subtree (\d+) (\d+)\n([A-Za-z0-9+/=]+)\n\n(.*?)\n((?:.*\n)*?)\n— (\S+) ([A-Za-z0-9+/=]+)\n', text, re.S)
    assert match, request_id
    start, end = int(match.group(1)), int(match.group(2))
    node = base64.b64decode(match.group(3), validate=True)
    header = (match.group(4) + '\n' + match.group(5)).split('\n')[:-1]
    assert header[0] == vector['origin']
    size = int(header[1])
    checkpoint_root = base64.b64decode(header[2], validate=True)
    extensions = header[3:]
    assert match.group(6).encode() == name
    payload = base64.b64decode(match.group(7), validate=True)
    assert payload[:4] == hint and len(payload) == 4 + 8 + 4627
    timestamp = int.from_bytes(payload[4:12], 'big')
    assert timestamp != 0 and timestamp <= vector['witness']['at'] + 30
    # The cosignature input has no extension field; it verifies whatever the extension text is.
    message = b'subtree/v1\n\0' + bytes([len(name)]) + name + timestamp.to_bytes(8, 'big') + bytes([len(origin)]) + origin \
        + (0).to_bytes(8, 'big') + size.to_bytes(8, 'big') + checkpoint_root
    assert verifies(message, payload[12:]), request_id
    assert (start, end, size) == (0, 1, 1) and node == checkpoint_root
    facts[request_id] = {'extensions': extensions, 'payload': payload}
assert facts['extension-v1']['extensions'] == ['opaque: v1'] and facts['extension-v2']['extensions'] == ['opaque: v2']
assert facts['without-extension']['extensions'] == []
assert facts['extension-v1']['payload'] == facts['extension-v2']['payload'] == facts['without-extension']['payload']
assert requests['without-extension'] == requests['extension-v1'].replace('\nopaque: v1\n\n', '\n\n')

stored = bytes.fromhex(source['subtree']['response']['utf8Hex'])
assert sha(stored) == vector['response']['sha256'] and len(stored) == vector['response']['bytes']
response_signature = base64.b64decode(stored.strip(), validate=True)
request_node = base64.b64decode(requests['without-extension'].split('\n')[1], validate=True)
assert verifies(cosigned_subtree(0, 0, 1, request_node), response_signature)

ENTRIES = ['verifySubtreeCheckpoint', 'verifySubtreeRequest', 'verifySubtreeRequestForHttp',
           'processSignSubtree', 'processSignSubtreeBytes', 'postSignSubtree']


def model(request_id, entry, refuse_extensions=True):
    refused = refuse_extensions and bool(facts[request_id]['extensions'])
    http = entry.startswith('processSignSubtree')
    expected = ('HTTP_400' if http else 'SUBTREE_CHECKPOINT_EXTENSIONS') if refused else ('HTTP_200' if http else 'VALID')
    return {'expected': expected, 'signerCalls': int(http and not refused),
            'httpRequests': int(entry == 'postSignSubtree' and not refused)}


cases = vector['cases']
assert [(case['request'], case['entry']) for case in cases] == [(r, e) for r in requests for e in ENTRIES]
for case in cases:
    assert case['id'] == f"subtree-{case['request']}-{case['entry']}"
    assert {key: case[key] for key in ('expected', 'signerCalls', 'httpRequests')} == model(case['request'], case['entry']), case['id']

# Red control: without the refusal, every extension case would be accepted and signed.
flipped = [case['id'] for case in cases if model(case['request'], case['entry'], False)['expected'] != case['expected']]
assert len(flipped) == 12 and all('extension-v' in item for item in flipped)

case_index = {case['id']: case for case in json.loads((root / 'cases.json').read_bytes())['cases']}
for case in cases:
    assert case_index[case['id']]['expected'] == case['expected']
    assert case_index[case['id']]['vector'] == 'vectors/subtree-extension-lines.json'
print('subtree extension-line vectors verified:', len(cases), 'cases;', len(flipped), 'flip without the refusal')
