"""Independently replay the authenticated bytes behind fixed state-root extents."""

import contextlib
import hashlib
import io
import json
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent.parent
source_bytes = (root / 'vectors/add-state-root.json').read_bytes()
vector = json.loads((root / 'vectors/add-root-extent.json').read_bytes())
sha = lambda value: hashlib.sha256(value).hexdigest()
assert vector['source'] == {'path': 'vectors/add-state-root.json', 'sha256': sha(source_bytes)}
with contextlib.redirect_stdout(io.StringIO()):
    checked = runpy.run_path(str(root / 'tools/verify-add-state-root-vectors.py'))


def raw(entry):
    value = bytes.fromhex(entry['utf8Hex'])
    assert len(value) == entry['bytes'] and sha(value) == entry['sha256']
    return value


request = raw(vector['request'])
success = raw(vector['success'])
conflict = raw(vector['conflict'])
assert request == checked['raw'](checked['vector']['request'])
assert success == checked['raw'](checked['vector']['success'])
assert request == checked['checked']['request']
assert success == checked['checked']['success']
assert conflict == b'8\n'
assert len(request) == 432 and len(success) == 6218
assert bytes.fromhex(vector['rootHex']) == checked['checked']['tree_hash'](checked['checked']['leaves'][:7])
assert vector['witness'] == checked['vector']['witness']
assert vector['log'] == checked['vector']['log']
assert [(item['id'], item['stateSize'], item['source'], item['expected'], item['rootReads'], item['signerCalls'])
        for item in vector['cases']] == [
    ('add-root-extent-ordinary-success', '7', 'ordinary', 'HTTP_200', 1, 1),
    ('add-root-extent-offset-stable', '7', 'offset-stable', 'HTTP_200', 1, 1),
    ('add-root-extent-growing-success', '7', 'growing-offset', 'HTTP_200', 1, 1),
    ('add-root-extent-shrinking-success', '7', 'shrinking-offset', 'ADD_CHECKPOINT_POLICY', 1, 0),
    ('add-root-extent-growing-conflict', '8', 'growing-offset', 'HTTP_409', 1, 0),
    ('add-root-extent-shrinking-conflict', '8', 'shrinking-offset', 'ADD_CHECKPOINT_POLICY', 1, 0),
]
print('state-root extent: independent 432-byte request, 6218-byte signed response and 409 bytes verified')
