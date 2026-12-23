"""Independent Python replay of a checkpoint carrying C2SP ML-DSA-44 and experimental ML-DSA-87 cosignatures."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_44, ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent
vector = json.loads((ROOT / 'vectors/mixed-parameter-set-checkpoint.json').read_bytes())
sha = lambda data: hashlib.sha256(data).digest()

name = vector['name'].encode('utf-8')
origin = vector['origin'].encode('utf-8')
root = sha(b'\x00' + vector['leafAscii'].encode('ascii'))
assert root.hex() == vector['rootHex']
stamp = vector['timestamp'].to_bytes(8, 'big')
message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + stamp + bytes([len(origin)]) + origin
           + (0).to_bytes(8, 'big') + (1).to_bytes(8, 'big') + root)
assert message.hex() == vector['signedInputHex']

spki44 = bytes.fromhex(vector['mlDsa44']['spkiHex'])
spki87 = bytes.fromhex(vector['mlDsa87']['spkiHex'])
pk44 = spki44[-ml_dsa_44.PUBLIC_KEY_SIZE:]
pk87 = spki87[-ml_dsa_87.PUBLIC_KEY_SIZE:]
assert len(spki44) == 1334 and ml_dsa_44.PUBLIC_KEY_SIZE == 1312 and len(spki87) == 2614
key_id44 = sha(name + b'\n' + b'\x06' + pk44)[:4]
hint87 = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki87)[:4]
assert key_id44.hex() == vector['mlDsa44']['keyIDHex']
assert hint87.hex() == vector['mlDsa87']['keyHintHex'] and key_id44 != hint87

sig44 = bytes.fromhex(vector['mlDsa44']['signatureHex'])
sig87 = bytes.fromhex(vector['mlDsa87']['signatureHex'])
assert len(sig44) == ml_dsa_44.SIGNATURE_SIZE == 2420 and len(sig87) == ml_dsa_87.SIGNATURE_SIZE == 4627
ml_dsa_44.verify(pk44, message, sig44)
ml_dsa_87.verify(pk87, message, sig87)
for verify, public_key, signature in ((ml_dsa_87.verify, pk87, sig44), (ml_dsa_44.verify, pk44, sig87)):
    try:
        verify(public_key, message, signature)
    except Exception:
        pass
    else:
        raise AssertionError('cross-parameter-set signature verified')

line = lambda key_id, signature: '— '.encode() + name + b' ' + base64.b64encode(key_id + stamp + signature) + b'\n'
note = origin + b'\n1\n' + base64.b64encode(root) + b'\n\n' + line(key_id44, sig44) + line(hint87, sig87)
assert len(note) == vector['note']['bytes'] and sha(note).hex() == vector['note']['sha256']

# Experimental selection admits only an ML-DSA-87 key whose experimental hint matches.
select = {'hint87': 'mlDsa87', 'keyID44': None}
valid = {('mlDsa87', 'sig87')}
for case in vector['cases']:
    selected = select[case['keyID']]
    if selected is None:
        result = 'NOTE_KEY_UNKNOWN'
    else:
        result = 'VALID' if (selected, case['signature']) in valid else 'INVALID_SIGNATURE'
    assert result == case['expected'], case['id']
print('independent mixed parameter-set replay: ML-DSA-44 and ML-DSA-87 cosignatures over identical bytes, '
      'C2SP 0x06 key ID and experimental hint, four selection outcomes')
