#!/usr/bin/env python3
"""Independently check vectors/key-forms.json.

Reads the DER, PEM and JSON samples with a small reader of its own, derives the result of each
case from the rule in draft.md, and checks that rules without one of the conditions change cases.
"""
import base64
import hashlib
import json
import re
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

root = Path(__file__).resolve().parent.parent
raw_file = (root / 'vectors/key-forms.json').read_bytes()
assert raw_file.endswith(b'\n') and b'\r' not in raw_file
vector = json.loads(raw_file)
sources = {}
for entry in vector['sources']:
    data = (root / entry['path']).read_bytes()
    assert hashlib.sha256(data).hexdigest() == entry['sha256']
    sources[entry['path']] = json.loads(data)
live, http = sources['vectors/subtree-live-sign.json']['witness'], sources['vectors/http-key-snapshot.json']['witness']
samples = {label: bytes.fromhex(item['hex']) for label, item in vector['samples'].items()}
assert all(len(samples[label]) == item['bytes'] for label, item in vector['samples'].items())

ALGORITHM = bytes.fromhex('300b0609608648016503040313')
PREFIX = bytes.fromhex('30820a32') + ALGORITHM + bytes.fromhex('03820a2100')
spki, raw = samples['spki'], samples['raw']
assert spki == bytes.fromhex(live['spkiHex']) == PREFIX + raw and len(raw) == 2592
assert vector['name'] == live['name']
hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + vector['name'].encode() + b'\n' + spki).digest()[:4]
assert hint.hex() == vector['hintHex']


def element(data, start=0):
    """The tag, the content and the end of one DER element with a definite length."""
    tag, length, start = data[start], data[start + 1], start + 2
    if length >= 0x80:
        count = length & 0x7f
        length, start = int.from_bytes(data[start:start + count], 'big'), start + count
    assert start + length <= len(data)
    return tag, data[start:start + length], start + length


def children(data):
    found, at = [], 0
    while at < len(data):
        tag, content, end = element(data, at)
        found.append((tag, content, data[at:end]))
        at = end
    return found


def pem_blocks(text):
    blocks = re.findall(r'-----BEGIN ([A-Z0-9 ]+)-----\n([A-Za-z0-9+/=\n]+)\n-----END \1-----\n', text.decode('ascii'))
    return [(label, base64.b64decode(body.replace('\n', ''), validate=True)) for label, body in blocks]


# The certificate holds the key and its signature verifies; the private samples hold the published key.
certificate = samples['certificate']
tag, content, end = element(certificate)
body, algorithm, signature = children(content)
assert tag == 0x30 and end == len(certificate) and algorithm[2] == ALGORITHM and signature[1][0] == 0
assert children(body[1])[6][2] == spki
ml_dsa_87.verify(raw, body[2], signature[1][1:])
version, algorithm, private = children(element(samples['pkcs8'])[1])
seed = element(private[1])[1]
assert algorithm[2] == ALGORITHM and len(seed) == 32 and seed in bytes.fromhex(live['pkcs8Hex'])[:80]
url = lambda text: base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
public_jwk, private_jwk = json.loads(samples['jwkPublic']), json.loads(samples['jwkPrivate'])
assert url(public_jwk['pub']) == url(private_jwk['pub']) == raw and url(private_jwk['priv']) == seed and 'priv' not in public_jwk
assert pem_blocks(samples['spkiPem']) == [('PUBLIC KEY', spki)]
assert pem_blocks(samples['certificatePem']) == [('CERTIFICATE', certificate)]
assert pem_blocks(samples['pkcs8Pem']) == [('PRIVATE KEY', samples['pkcs8'])]
assert pem_blocks(samples['spkiThenCertificatePem']) == [('PUBLIC KEY', spki), ('CERTIFICATE', certificate)]
assert pem_blocks(samples['certificateThenSpkiPem']) == [('CERTIFICATE', certificate), ('PUBLIC KEY', spki)]
assert [label for label, _ in pem_blocks(samples['encryptedPem'])] == ['ENCRYPTED PRIVATE KEY']
assert samples['oneByteMore'] == spki + b'\0' and samples['twoKeys'] == spki + spki and samples['oneByteLess'] == spki[:-1]
assert samples['nullParameters'] == bytes.fromhex('30820a34300d06096086480165030403130500' '03820a2100') + raw
assert samples['unusedBits1'] == PREFIX[:-1] + b'\1' + raw
assert samples['mlDsa44'] == bytes.fromhex(http['legacy44SpkiHex']) and samples['spkiHexText'] == spki.hex().encode()

other = bytes.fromhex(http['otherSpkiHex'])
assert pem_blocks(samples['otherSpkiPem']) == [('PUBLIC KEY', other)] and other[:len(PREFIX)] == PREFIX and other != spki
wires = sources['vectors/http-key-snapshot.json']['wires']['sign']
line = bytes.fromhex(wires['request']['utf8Hex']).decode().rstrip('\n').split('\n')[-1].split(' ')
key_id = lambda key: hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + line[1].encode() + b'\n' + key).digest()[:4]
assert base64.b64decode(line[2])[:4] == key_id(spki) != key_id(other)

BYTES = {'Buffer', 'Uint8Array', 'Uint8Array view'}


def reads_as_key(data, whole=True):
    """An ML-DSA-87 SPKI, alone or, without `whole`, at the start of the bytes."""
    return data == spki if whole else data[:len(spki)] == spki


def result(case, without=None):
    if case.get('name', vector['name']) == '':
        return 'SUBTREE_NAME'
    if 'value' in case:
        return 'VALID' if case['value']['as'] in ('KeyObject public', 'KeyObject private') else 'NOTE_KEY_SCHEME'
    fields = case['fields']
    text = lambda name: fields.get(name, {}).get('text')
    if case.get('object') == 'proxy' or case.get('throws') or 'key' not in fields:
        return 'NOTE_KEY_SCHEME'
    # The own members of the object: a symbol and a member that is not enumerable count too.
    own = set() if case.get('object') == 'inherited' else set(fields) - {case.get('inherited')}
    count = len(own) + ('symbol' in case and without != 'symbol')
    if without == 'enumerable':
        count = len(own - {case.get('hidden')})
    if without != 'count' and count != 3:
        return 'NOTE_KEY_SCHEME'
    if not {'key', 'format', 'type'} <= (set(fields) if without == 'own' else own) or 'getter' in case and without != 'data':
        return 'NOTE_KEY_SCHEME'
    if without != 'format' and text('format') != 'der' or without != 'type' and text('type') != 'spki':
        return 'NOTE_KEY_SCHEME'
    allowed = BYTES | {'ArrayBuffer', 'array', 'Int8Array', 'Uint8ClampedArray'} if without == 'bytes' else BYTES
    if fields['key']['as'] not in allowed or not reads_as_key(samples[fields['key']['sample']], without != 'whole'):
        return 'NOTE_KEY_SCHEME'
    return 'VALID'


CALLS = {'verify-checkpoint': 'verifySubtreeCheckpoint', 'verify-request': 'verifySubtreeRequest'}
cases = {case['id'].removeprefix('key-forms-'): case for case in vector['cases']}
assert len(cases) == len(vector['cases']) == 72
for name, case in cases.items():
    assert result(case) == case['expected'], name
    # A refused key sends no request, and an accessor is not called.
    assert case['call'] == CALLS.get(name.rsplit('-other', 1)[0], 'postAddCheckpoint' if name.startswith('post-') else 'mlDsa87KeyID'), name
    assert case.get('posts') == (0 if name.startswith('post-') else None), name
    assert case.get('reads') == (0 if 'getter' in case else None), name
changed = {without: sorted(name for name, case in cases.items() if result(case, without) != case['expected']) 
           for without in ('format', 'type', 'bytes', 'whole', 'count', 'symbol', 'enumerable', 'own', 'data')}
assert changed == {
    'format': ['der-format-capitals', 'der-format-pem'],
    'type': ['der-type-pkcs1', 'der-type-pkcs8'],
    'bytes': ['der-array-of-numbers', 'der-arraybuffer', 'der-int8array', 'der-uint8clampedarray'],
    'whole': ['der-one-byte-more', 'der-two-keys'],
    'count': ['der-further-fields', 'der-hidden-member-more', 'der-one-member-more', 'der-symbol-member-more'],
    'symbol': ['der-symbol-member-more'],
    'enumerable': ['der-hidden-key', 'der-hidden-member-more', 'der-symbol-member-more'],
    'own': ['der-type-on-the-prototype'],
    'data': ['getter-format', 'getter-key', 'getter-type'],
}
accepted = [name for name, case in cases.items() if case['expected'] == 'VALID']
print(f'key-forms vectors verified: {len(cases)} cases, {len(accepted)} accepted, {len(samples)} samples')
