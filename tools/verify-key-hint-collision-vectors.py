"""Independently verify frozen collision SPKI, hint and signature bytes."""

import hashlib
import json
from pathlib import Path

from pqcrypto import InvalidSignatureError
from pqcrypto.sign import ml_dsa_87

root=Path(__file__).resolve().parent.parent
raw=(root/'vectors/key-hint-collision.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector=json.loads(raw)
source_raw=(root/vector['sourceSignedInputVector']).read_bytes()
assert hashlib.sha256(source_raw).hexdigest()==vector['sourceSha256']
source=json.loads(source_raw)
assert vector['profile']==source['profile']
name=bytes.fromhex(vector['nameUtf8Hex'])
assert name==bytes.fromhex(source['nameUtf8Hex'])
hint=bytes.fromhex(vector['keyHintHex'])
assert len(hint)==4
keys={label:bytes.fromhex(vector[label+'SpkiHex']) for label in ('first','second')}
assert all(len(spki)==2614 for spki in keys.values())
assert keys['first']!=keys['second']
assert all(bytes.fromhex('0609608648016503040313') in spki for spki in keys.values())
for spki in keys.values():
    derived=hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n'+name+b'\n'+spki).digest()[:4]
    assert derived==hint
message=bytes.fromhex(vector['signedInputHex'])
signature=bytes.fromhex(vector['secondSignatureHex'])
assert message==bytes.fromhex(source['signedInputHex'])
assert len(message)==103 and len(signature)==ml_dsa_87.SIGNATURE_SIZE==4627
assert message.startswith(b'subtree/v1\n\0')
assert message[12]==len(name) and message[13:13+len(name)]==name

def verifies(label):
    public=keys[label][-ml_dsa_87.PUBLIC_KEY_SIZE:]
    try:
        ml_dsa_87.verify(public,message,signature,context=b'')
    except InvalidSignatureError:
        return False
    return True

assert {label:verifies(label) for label in keys}==vector['signatureChecks']=={'first':False,'second':True}
expected={
    'key-hint-collision-first-only':(['first'],'VALID','first'),
    'key-hint-collision-second-only':(['second'],'VALID','second'),
    'key-hint-collision-first-second':(['first','second'],'NOTE_KEY_AMBIGUOUS',None),
    'key-hint-collision-second-first':(['second','first'],'NOTE_KEY_AMBIGUOUS',None),
    'key-hint-collision-first-with-legacy44':(['first','legacy44'],'VALID','first'),
}
cases={item['id']:item for item in vector['cases']}
assert len(cases)==len(vector['cases'])==len(expected)
for id,(labels,result,selected) in expected.items():
    case=cases[id]
    assert case['keys']==labels and case['expected']==result
    assert case.get('selected')==selected
print(f'Verified 2 distinct SPKI byte strings, common hint, 103-byte input, stored ML-DSA-87 signature and {len(cases)} case descriptors')
