"""Independent Python replay of the experimental ML-DSA-87 add-checkpoint vectors.

Rebuilds the RFC 6962 trees and consistency proofs, re-derives every expected
status from the pinned tlog-witness rules, and verifies the frozen ML-DSA-87
checkpoint cosignatures. Ed25519 log signatures are checked for key ID and
structure and verified with the RFC 8032 reference algorithm in ed25519_verify.py,
independently of the Node suite.
"""

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

from pqcrypto.sign import ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location('ed25519_verify', ROOT / 'tools/ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ed25519)
# RFC 8032 Section 7.1 test 1.
assert ed25519.verify(bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), b'', bytes.fromhex(
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'))
vector = json.loads((ROOT / 'vectors/add-checkpoint.json').read_bytes())
sha = lambda *parts: hashlib.sha256(b''.join(parts)).digest()
source_bytes = (ROOT / 'vectors/subtree-live-sign.json').read_bytes()
assert sha(source_bytes).hex() == vector['sources']['sourceLiveVectorSha256']


def split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def tree_hash(leaves):
    if not leaves:
        return sha()
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return sha(b'\x01', tree_hash(leaves[:k]), tree_hash(leaves[k:]))


def subproof(m, leaves, complete):
    n = len(leaves)
    if m == n:
        return [] if complete else [tree_hash(leaves)]
    k = split(n)
    if m <= k:
        return subproof(m, leaves[:k], complete) + [tree_hash(leaves[k:])]
    return subproof(m - k, leaves[k:], False) + [tree_hash(leaves[:k])]


def proof_for(m, leaves):
    return [] if m in (0, len(leaves)) else subproof(m, leaves, True)


def verify_consistency(m, n, old_root, new_root, proof):
    if m > n or len(proof) > 63:
        return False
    if m == 0:
        return not proof
    if m == n:
        return not proof and old_root == new_root
    path = ([old_root] if m & (m - 1) == 0 else []) + list(proof)
    if not path:
        return False
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = sha(b'\x01', c, fr)
            sr = sha(b'\x01', c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = sha(b'\x01', sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


leaves = [sha(b'\x00', (vector['leafPrefixAscii'] + str(i)).encode('ascii')) for i in range(vector['leafCount'])]
roots = {int(n): bytes.fromhex(h) for n, h in vector['roots'].items()}
for n, value in roots.items():
    assert tree_hash(leaves[:n]) == value, n
assert roots[0] == hashlib.sha256(b'').digest()
for n in range(1, 21):
    for m in range(0, n + 1):
        assert verify_consistency(m, n, tree_hash(leaves[:m]), tree_hash(leaves[:n]), proof_for(m, leaves[:n]))
# Size-confusion inputs that only the in-loop and final sn checks reject.
for (pm, pn), (cm, cn) in (((7, 8), (6, 8)), ((7, 8), (6, 7)), ((1, 2), (1, 3)), ((1, 2), (1, 4)), ((1, 2), (1, 5))):
    assert not verify_consistency(cm, cn, tree_hash(leaves[:pm]), tree_hash(leaves[:pn]), proof_for(pm, leaves[:pn]))

origin = vector['log']['origin']
log_spki = bytes.fromhex(vector['log']['ed25519SpkiHex'])
assert len(log_spki) == 44
log_key_id = sha((origin + '\n').encode(), b'\x01', log_spki[-32:])[:4]
assert log_key_id.hex() == vector['log']['keyIDHex']
witness_name = vector['witness']['name'].encode('utf-8')
witness_spki = bytes.fromhex(vector['witness']['spkiHex'])
witness_pk = witness_spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n', witness_name, b'\n', witness_spki)[:4]
at = vector['witness']['at']
LINE = re.compile(r'^— (\S+) ([A-Za-z0-9+/]+=*)$')


def expected_status(text, state_size):
    head, sep, checkpoint = text.partition('\n\n')
    if not sep:
        return 400
    lines = head.split('\n')
    match = re.fullmatch(r'old (0|[1-9][0-9]{0,19})', lines[0])
    if not match or int(match.group(1)) >= 2 ** 64 or len(lines) - 1 > 63:
        return 400
    old = int(match.group(1))
    proof = []
    for line in lines[1:]:
        raw = base64.b64decode(line, validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode() != line:
            return 400
        proof.append(raw)
    body, _, sigs = checkpoint.partition('\n\n')
    log_origin, size_text, root_text = body.split('\n')
    size = int(size_text)
    root = base64.b64decode(root_text, validate=True)
    if log_origin != origin:
        return 404
    signatures = [LINE.match(line).groups() for line in sigs.rstrip('\n').split('\n')]
    trusted = [base64.b64decode(p) for n, p in signatures if n == origin and base64.b64decode(p)[:4] == log_key_id]
    if not trusted or not all(ed25519.verify(log_spki[-32:], (body + '\n').encode('utf-8'), sig[4:]) for sig in trusted):
        return 403
    if old > size:
        return 400
    if old != state_size:
        return 409
    if size == 0 and root != roots[0]:
        return 422
    old_root = roots[0] if old == 0 else roots[state_size]
    return 200 if verify_consistency(old, size, old_root, root, proof) else 422


notes = {}
for case in vector['cases']:
    wire = bytes.fromhex(case['wireUtf8Hex'])
    assert len(wire) == case['wireBytes'] and sha(wire).hex() == case['wireSha256'], case['id']
    text = wire.decode('utf-8', errors='strict')
    response = bytes.fromhex(case['responseUtf8Hex']).decode('utf-8')
    status = expected_status(text, case['stateSize'])
    assert status == case['status'], (case['id'], status)
    if status == 200:
        size = int(text.split('\n\n')[1].split('\n')[1])
        name, payload_text = LINE.match(response.rstrip('\n')).groups()
        payload = base64.b64decode(payload_text, validate=True)
        assert name.encode() == witness_name and payload[:4] == hint and int.from_bytes(payload[4:12], 'big') == at
        message = (b'subtree/v1\n\0' + bytes([len(witness_name)]) + witness_name + at.to_bytes(8, 'big')
                   + bytes([len(origin)]) + origin.encode() + (0).to_bytes(8, 'big') + size.to_bytes(8, 'big') + roots[size])
        ml_dsa_87.verify(witness_pk, message, payload[12:])
    elif status == 409:
        assert case['contentType'] == 'text/x.tlog.size' and response == f"{case['stateSize']}\n"
    else:
        assert response == '' and case['contentType'] is None
for client in vector['clientCases']:
    lines = bytes.fromhex(client['responseUtf8Hex']).decode('utf-8').rstrip('\n').split('\n')
    matching = [line for line in lines if (m := LINE.match(line)) and m.group(1).encode() == witness_name
                and base64.b64decode(m.group(2))[:4] == hint]
    assert client['expected'] == 'VALID' and len(matching) == 1 and len(lines) == 2 and not LINE.match(lines[0])

print(f"independent add-checkpoint replay: {len(vector['cases'])} request wires, RFC 6962 proofs for all sizes up to 20, "
      f"Ed25519 log signatures and {sum(c['status'] == 200 for c in vector['cases'])} ML-DSA-87 checkpoint cosignatures verified")
