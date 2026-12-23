"""Independently verify the fixed bytes and case descriptions; Node replays Proxy behavior."""

import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parent.parent
raw=(root/'vectors/candidate-container.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector=json.loads(raw)
source=json.loads((root/'vectors/key-discovery.json').read_bytes())
assert vector['profile']==source['profile']
assert vector['sourceSpkiVector']=='vectors/key-discovery.json'
name=bytes.fromhex(vector['nameUtf8Hex'])
assert name==source['name'].encode('utf8')
assert vector['keyHintHex']==source['keyHint']
keys={id:bytes.fromhex(value) for id,value in source['keys'].items()}
for id,spki in keys.items():
    assert hashlib.sha256(spki).hexdigest()==vector['spkiSha256'][id]
assert b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13' in keys['primary']
assert b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11' in keys['legacy44']
hint=hashlib.sha256(b'certconcord/tlog-ml-dsa-87/v1\n'+name+b'\n'+keys['primary']).digest()[:4]
assert hint.hex()==vector['keyHintHex']
expected={
    'candidate-container-ordinary':('ordinary',['primary'],'VALID'),
    'candidate-container-legacy44':('ordinary',['legacy44'],'NOTE_KEY_UNKNOWN'),
    'candidate-container-active-proxy':('active-proxy',['primary'],'NOTE_KEY_CANDIDATES'),
    'candidate-container-revoked-proxy':('revoked-proxy',['primary'],'NOTE_KEY_CANDIDATES'),
}
cases={item['id']:item for item in vector['cases']}
assert len(cases)==len(vector['cases'])==len(expected)
for id,(kind,labels,result) in expected.items():
    assert (cases[id]['kind'],cases[id]['keys'],cases[id]['expected'])==(kind,labels,result)
print(f'Verified name, hint, 3 SPKI hashes and {len(cases)} case descriptors; Node replays Proxy behavior')
