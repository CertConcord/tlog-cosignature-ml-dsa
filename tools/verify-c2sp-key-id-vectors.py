#!/usr/bin/env python3
"""Independently recompute the C2SP signed-note key IDs in vectors/c2sp-key-id.json.

key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]
(C2SP signed-note, pinned v1.1.0 at b2dd9892338af7009733a4575a6da05811ffae6c).
The public key is the raw ML-DSA key extracted from DER SPKI here, without Node.
"""

import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OIDS = {'ml-dsa-44': (bytes.fromhex('608648016503040311'), 1312), 'ml-dsa-87': (bytes.fromhex('608648016503040313'), 2592)}


def read_tlv(data, offset, tag):
    assert data[offset] == tag, (offset, data[offset], tag)
    first = data[offset + 1]
    offset += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        assert 1 <= count <= 2
        length = int.from_bytes(data[offset:offset + count], 'big')
        assert length >= 0x80 and (count == 1 or length >= 0x100)
        offset += count
    return data[offset:offset + length], offset + length


def raw_public_key(spki, parameter_set):
    oid, raw_length = OIDS[parameter_set]
    body, end = read_tlv(spki, 0, 0x30)
    assert end == len(spki)
    algorithm, offset = read_tlv(body, 0, 0x30)
    algorithm_oid, algorithm_end = read_tlv(algorithm, 0, 0x06)
    assert algorithm_oid == oid and algorithm_end == len(algorithm), 'ML-DSA SPKI has no parameters'
    bit_string, offset = read_tlv(body, offset, 0x03)
    assert offset == len(body)
    assert bit_string[0] == 0 and len(bit_string) == raw_length + 1
    return bit_string[1:]


def key_id(name, separator, signature_type, public_key):
    return hashlib.sha256(name.encode('utf-8') + separator + signature_type + public_key).digest()[:4]


def main():
    vector_bytes = (ROOT / 'vectors/c2sp-key-id.json').read_bytes()
    vector = json.loads(vector_bytes)
    source_bytes = (ROOT / vector['keys']['vector']).read_bytes()
    assert hashlib.sha256(source_bytes).hexdigest() == vector['keys']['sha256']
    source = json.loads(source_bytes)
    name = vector['name']
    assert name == source['name'] and name and ' ' not in name and '+' not in name

    spki = {'ml-dsa-44': bytes.fromhex(source['mlDsa44']['spkiHex']), 'ml-dsa-87': bytes.fromhex(source['mlDsa87']['spkiHex'])}
    raw = {key: raw_public_key(value, key) for key, value in spki.items()}
    entries = {'ml-dsa-44': vector['mlDsa44'], 'ml-dsa-87': vector['mlDsa87']}
    for parameter_set, entry in entries.items():
        assert len(raw[parameter_set]) == entry['rawPublicKeyBytes']
        assert len(spki[parameter_set]) == entry['spkiBytes']
        assert hashlib.sha256(raw[parameter_set]).hexdigest() == entry['rawPublicKeySha256']

    private_type = bytes([0xFF]) + b'certconcord/tlog-ml-dsa-87/v1'
    assert vector['mlDsa44']['signatureTypeHex'] == '06'
    assert bytes.fromhex(vector['mlDsa87']['signatureTypeHex']) == private_type
    assert vector['mlDsa87']['signatureTypeIdentifierAscii'] == private_type[1:].decode('ascii')

    expected = {
        'ml-dsa-44': key_id(name, b'\n', b'\x06', raw['ml-dsa-44']),
        'ml-dsa-87': key_id(name, b'\n', private_type, raw['ml-dsa-87']),
    }
    assert expected['ml-dsa-44'].hex() == vector['mlDsa44']['keyIDHex'] == source['mlDsa44']['keyIDHex']
    assert expected['ml-dsa-87'].hex() == vector['mlDsa87']['keyIDHex']

    legacy_hint = hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n' + (name + '\n').encode() + spki['ml-dsa-87']).digest()[:4]
    assert legacy_hint.hex() == vector['mlDsa87']['experimentalKeyHintHex'] == source['mlDsa87']['keyHintHex']
    assert legacy_hint != expected['ml-dsa-87']

    vkey = vector['mlDsa87']['verifierKey']
    vkey_name, vkey_id, material = vkey.split('+', 2)
    assert vkey_name == name and vkey_id == expected['ml-dsa-87'].hex()
    assert base64.b64decode(material, validate=True) == private_type + raw['ml-dsa-87']

    # Red controls required by the profile: each wrong derivation must not reproduce the key ID.
    red = {
        'DER SPKI instead of raw ML-DSA-87 key': key_id(name, b'\n', private_type, spki['ml-dsa-87']),
        'DER SPKI instead of raw ML-DSA-44 key': key_id(name, b'\n', b'\x06', spki['ml-dsa-44']),
        'marker 0xfe': key_id(name, b'\n', b'\xfe' + private_type[1:], raw['ml-dsa-87']),
        'marker 0x06': key_id(name, b'\n', b'\x06', raw['ml-dsa-87']),
        'marker without identifier': key_id(name, b'\n', b'\xff', raw['ml-dsa-87']),
        'identifier without marker': key_id(name, b'\n', private_type[1:], raw['ml-dsa-87']),
        'no LF after ML-DSA-87 name': key_id(name, b'', private_type, raw['ml-dsa-87']),
        'no LF after ML-DSA-44 name': key_id(name, b'', b'\x06', raw['ml-dsa-44']),
    }
    for label, value in red.items():
        assert value not in expected.values(), label

    cases = vector['cases']
    assert len(cases) == 10 and len({case['id'] for case in cases}) == 10
    for case in cases:
        public_key = raw[case['parameterSet']] if case['publicKeyEncoding'] == 'raw' else spki[case['parameterSet']]
        assert case['publicKeyEncoding'] in ('raw', 'spki') and case['separatorHex'] in ('0a', '')
        derived = key_id(name, bytes.fromhex(case['separatorHex']), bytes.fromhex(case['typeHex']), public_key)
        assert derived.hex() == case['keyIDHex'], case['id']
        outcome = 'VALID' if derived == expected[case['parameterSet']] else 'KEY_ID_MISMATCH'
        assert outcome == case['expected'], case['id']
        if outcome == 'KEY_ID_MISMATCH':
            assert derived in red.values(), case['id']
    assert [case['id'] for case in cases if case['expected'] == 'VALID'] == [
        'c2sp-key-id-mldsa44-type-06-raw', 'c2sp-key-id-mldsa87-type-ff-raw']

    case_index = {case['id']: case for case in json.loads((ROOT / 'cases.json').read_bytes())['cases']}
    for case in cases:
        assert case_index[case['id']]['expected'] == case['expected']
        assert case_index[case['id']]['vector'] == 'vectors/c2sp-key-id.json'
    print('c2sp key ID vectors verified:', vector['mlDsa44']['keyIDHex'], vector['mlDsa87']['keyIDHex'], len(cases), 'cases,', len(red), 'red controls')


if __name__ == '__main__':
    main()
