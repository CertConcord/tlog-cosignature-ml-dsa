"""Independent Python replay of the multi-signature checkpoint signature-count vectors."""

import base64
import hashlib
import json
from pathlib import Path

from pqcrypto.sign import ml_dsa_87

ROOT = Path(__file__).resolve().parent.parent
vector = json.loads((ROOT / 'vectors/checkpoint-signature-count.json').read_bytes())
sha = lambda data: hashlib.sha256(data).digest()

assert vector['minimumRequiredBySignedNote'] == 16 and vector['maxSignatureLines'] == 64
origin = vector['origin'].encode('utf-8')
root = sha(b'\x00' + vector['leafAscii'].encode('ascii'))
assert root.hex() == vector['rootHex']
stamp = vector['timestamp'].to_bytes(8, 'big')
body = origin + b'\n1\n' + base64.b64encode(root) + b'\n\n'
assert body.hex() == vector['bodyUtf8Hex']

lines = []
for item in vector['witnesses']:
    name = item['name'].encode('utf-8')
    spki = bytes.fromhex(item['spkiHex'])
    public_key = spki[-ml_dsa_87.PUBLIC_KEY_SIZE:]
    hint = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name + b'\n' + spki)[:4]
    assert hint.hex() == item['keyHintHex']
    message = (b'subtree/v1\n\0' + bytes([len(name)]) + name + stamp + bytes([len(origin)]) + origin
               + (0).to_bytes(8, 'big') + (1).to_bytes(8, 'big') + root)
    assert message.hex() == item['signedInputHex']
    signature = bytes.fromhex(item['signatureHex'])
    assert len(signature) == ml_dsa_87.SIGNATURE_SIZE == 4627
    ml_dsa_87.verify(public_key, message, signature)
    lines.append('— '.encode() + name + b' ' + base64.b64encode(hint + stamp + signature) + b'\n')
assert len(lines) == 16 and len({item['name'] for item in vector['witnesses']}) == 16

prefix = vector['filler']['namePrefix'].encode()
payload = vector['filler']['payloadBase64'].encode()
assert len(base64.b64decode(payload, validate=True)) > 4
filler = lambda count: b''.join('— '.encode() + prefix + str(i).encode() + b' ' + payload + b'\n' for i in range(count))
signed = b''.join(lines)
notes = {
    'envelope-16-mldsa87-cosignatures': body + signed,
    'envelope-64-signature-lines': body + signed + filler(48),
    'envelope-65-signature-lines': body + signed + filler(49),
    'envelope-10000-signature-lines': body + filler(10000),
}
for case in vector['cases']:
    note = notes[case['id']]
    assert len(note) == case['noteBytes'] and sha(note).hex() == case['noteSha256'], case['id']
    text = note.decode('utf-8', errors='strict')
    signature_lines = text[text.index('\n\n') + 2:-1].split('\n')
    assert len(signature_lines) == case['signatureLineCount']
    assert all(line.startswith('— ') for line in signature_lines)
    within = len(signature_lines) <= vector['maxSignatureLines']
    assert case['expected'] == ('VALID' if within else 'CHECKPOINT_SIGNATURE_LIMIT'), case['id']
    # Accepted envelopes decode the root and every signature line; rejected ones decode only the root.
    assert case['base64Decodes'] == (1 + len(signature_lines) if within else 1), case['id']
print('independent checkpoint signature-count replay: 16 ML-DSA-87 cosignatures verified, '
      '16 and 64 lines within the bound, 65 and 10000 lines beyond it')
