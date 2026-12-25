#!/usr/bin/env python3
"""Independently check vectors/tlog-policy-octets.json.

Reads each policy file with the Python policy reader and takes the URL of the log line
from the octets of the file, without the Node reference. The outcome of a case is
derived first and compared with the stored one afterwards.
"""

import hashlib
import importlib.util
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
sha = lambda data: hashlib.sha256(data).hexdigest()
vector = json.loads((root / 'vectors/tlog-policy-octets.json').read_bytes())
for path, digest in vector['sourceVectors'].items():
    assert sha((root / path).read_bytes()) == digest, path
source = json.loads((root / 'vectors/tlog-policy.json').read_bytes())
assert all(source['vkeys'][name] == value for name, value in vector['vkeys'].items())

accepted = 0
for case in vector['cases']:
    lines = []
    for line in case['policy']['lines']:
        for name, value in vector['vkeys'].items():
            line = line.replace(f'<{name}>', value)
        lines.append(line.encode('latin-1'))
    data = b''.join(line + b'\n' for line in lines)
    assert sha(data) == case['policySha256'], case['id']
    outcome, url = 'VALID', None
    try:
        shared.parse_policy(data)
        fields = [field for field in lines[0].replace(b'\t', b' ').split(b' ') if field]
        assert fields[0] == b'log'
        url = fields[2].hex() if len(fields) == 3 else None
        accepted += 1
    except shared.Refused as error:
        outcome = str(error)
    assert (outcome, url) == (case['expected'], case.get('logUrlHex')), (case['id'], outcome, url)
assert accepted == 3
print('tlog-policy-octets vectors verified', len(vector['cases']))
