"""Independent Python replay of the tlog-witness monitor checkpoint vectors."""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location('ed25519_verify', ROOT / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ed25519)
vector = json.loads((ROOT / 'vectors/monitor-checkpoint.json').read_bytes())
sha = lambda *parts: hashlib.sha256(b''.join(parts)).digest()
assert sha((ROOT / 'vectors/subtree-live-sign.json').read_bytes()).hex() == vector['sources']['sourceLiveVectorSha256']


def split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def tree_hash(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return sha(b'\x01', tree_hash(leaves[:k]), tree_hash(leaves[k:]))


leaves = [sha(b'\x00', (vector['leafPrefixAscii'] + str(i)).encode('ascii')) for i in range(13)]
for n, value in vector['roots'].items():
    assert tree_hash(leaves[:int(n)]).hex() == value
origin = vector['log']['origin']
assert sha(origin.encode()).hex() == vector['log']['originSha256']
log_pk = bytes.fromhex(vector['log']['ed25519SpkiHex'])[-32:]
assert sha((origin + '\n').encode(), b'\x01', log_pk)[:4].hex() == vector['log']['keyIDHex']
name = vector['witness']['name'].encode()
spki = bytes.fromhex(vector['witness']['spkiHex'])
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n', name, b'\n', spki)[:4]
LINE = re.compile(r'^— (\S+) ([A-Za-z0-9+/]+=*)$')

for exchange in vector['exchanges']:
    note = bytes.fromhex(exchange['monitorNoteUtf8Hex'])
    assert sha(note).hex() == exchange['monitorNoteSha256']
    body, sep, signatures = note.decode('utf-8').partition('\n\n')
    assert sep
    log_origin, size, root = body.split('\n')
    assert log_origin == origin and int(size) == exchange['size'] and base64.b64decode(root).hex() == vector['roots'][size]
    lines = [LINE.match(line).groups() for line in signatures.rstrip('\n').split('\n')]
    assert [n for n, _ in lines] == [origin, vector['witness']['name']]
    log_payload = base64.b64decode(lines[0][1])
    assert log_payload[:4].hex() == vector['log']['keyIDHex']
    assert ed25519.verify(log_pk, (body + '\n').encode(), log_payload[4:])
    payload = base64.b64decode(lines[1][1])
    assert payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == exchange['at'] > 0
    message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + payload[4:12] + bytes([len(origin)]) + origin.encode()
               + (0).to_bytes(8, 'big') + int(size).to_bytes(8, 'big') + base64.b64decode(root))
    ml_dsa_87.verify(spki[-ml_dsa_87.PUBLIC_KEY_SIZE:], message, payload[12:])

known = {vector['log']['originSha256']}
for case in vector['cases']:
    match = re.fullmatch(r'([0-9a-f]{64})/checkpoint', case['path'])
    status = 200 if match and match.group(1) in known else 404
    assert status == case['status'] and case['expected'] == f'HTTP_{status}', case['id']
latest_at = vector['exchanges'][-1]['at']
for case in vector['maxAgeCases']:
    stale = case['maxAge'] is not None and case['at'] - latest_at > case['maxAge']
    assert case['expected'] == ('MONITOR_STALE' if stale else 'VALID'), case['id']
assert [c['expected'] for c in vector['maxAgeCases']] == ['VALID', 'MONITOR_STALE', 'VALID']

print(f"independent monitor replay: {len(vector['exchanges'])} monitor checkpoints with Ed25519 log and ML-DSA-87 witness "
      f"signatures verified, {len(vector['cases'])} paths")
