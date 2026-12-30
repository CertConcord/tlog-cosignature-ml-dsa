#!/usr/bin/env python3
"""Independently check vectors/tlog-proof.json.

Parses each file from C2SP tlog-proof.md at 09f3e519, applies the policy with the
shared Python verifier and checks inclusion with the RFC 9162 Section 2.1.3.2 steps.
Small-tree roots and leaf hashes are rebuilt from their records. The outcome of a
case is derived first and compared with the stored one afterwards.
"""

import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from superseded_index import count_for

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('tlog_policy_verify', root / 'tools/tlog_policy_verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
Refused, need, strict_base64 = shared.Refused, shared.need, shared.strict_base64
sha = lambda data: hashlib.sha256(data).digest()
vector = json.loads((root / 'vectors/tlog-proof.json').read_bytes())
source_bytes = (root / 'vectors/add-checkpoint.json').read_bytes()
assert sha(source_bytes).hex() == vector['sourceVectors']['vectors/add-checkpoint.json']
source = json.loads(source_bytes)


def tree(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while 2 * k < len(leaves):
        k *= 2
    return sha(b'\x01' + tree(leaves[:k]) + tree(leaves[k:]))


records = [(vector['recordPrefixAscii'] + f'{i:04}').encode() for i in range(8)]
own = [sha(b'\0' + item) for item in records]
imported = [sha(b'\0' + (source['leafPrefixAscii'] + str(i)).encode()) for i in range(13)]
for name, note in vector['checkpoints'].items():
    match = re.fullmatch(r'(source-)?size-(\d+)(-(?:witnessed|bad-log|no-signature))?', name)
    if match:
        lines, count = note.split('\n'), int(match[2])
        assert lines[1] == str(count) and base64.b64decode(lines[2]) == tree((imported if match[1] else own)[:count]), name


def parse_checkpoint(note):
    """Envelope checks that the cases reach."""
    text, blank, tail = note.partition('\n\n')
    need(blank and note.endswith('\n') and '\r' not in note, 'CHECKPOINT_ENCODING')
    origin, size, node = text.split('\n')[:3]
    need(shared.name_ok(origin), 'SUBTREE_NAME')
    assert tail and len(strict_base64(node)) == 32 and int(size) < 2**64
    return origin, int(size), strict_base64(node)


def parse(data):
    need(len(data) <= 2097152, 'TLOG_PROOF_ENCODING')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused('TLOG_PROOF_ENCODING') from None
    head, blank, checkpoint = text.partition('\n\n')
    rows = head.split('\n')
    need(blank and rows.pop(0) == 'c2sp.org/tlog-proof@v1', 'TLOG_PROOF_SYNTAX')
    extra = None
    if rows and rows[0].startswith('extra '):
        extra = strict_base64(rows.pop(0)[6:])
        need(extra is not None, 'TLOG_PROOF_EXTRA')
    need(rows and rows[0].startswith('index '), 'TLOG_PROOF_SYNTAX')
    digits = rows.pop(0)[6:]
    need(digits and set(digits) <= set('0123456789') and (digits == '0' or digits[0] != '0') and int(digits) < 2**64,
         'TLOG_PROOF_INDEX')
    need(len(rows) <= 64, 'TLOG_PROOF_LIMIT')
    hashes = [strict_base64(row) for row in rows]
    need(all(item is not None and len(item) == 32 for item in hashes), 'TLOG_PROOF_HASH')
    parse_checkpoint(checkpoint)
    return int(digits), hashes, checkpoint, extra


def included(leaf, index, size, hashes, node):
    """RFC 9162 Section 2.1.3.2."""
    fn, sn, r = index, size - 1, leaf
    for p in hashes:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = sha(b'\x01' + p + r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = sha(b'\x01' + r + p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == node


def file_bytes(case):
    if 'fileHex' in case:
        return bytes.fromhex(case['fileHex'])
    head = re.sub(r'<zeros:(\d+)>', lambda m: base64.b64encode(bytes(int(m[1]))).decode(), case['head'])
    return (head + (vector['checkpoints'][case['checkpoint']] if case['checkpoint'] else '')).encode()


kinds = {}
for case in vector['cases']:
    outcome, result, written = 'VALID', None, None
    try:
        if case['kind'] == 'format':
            index, hashes = int(case['index']), [bytes.fromhex(item) for item in case['hashesHex']]
            extra = None if case['extraHex'] is None else bytes.fromhex(case['extraHex'])
            need(len(hashes) <= 64, 'TLOG_PROOF_LIMIT')
            need(extra != b'', 'TLOG_PROOF_EXTRA')
            rows = ['c2sp.org/tlog-proof@v1'] + ([] if extra is None else ['extra ' + base64.b64encode(extra).decode()])
            rows += [f'index {index}'] + [base64.b64encode(item).decode() for item in hashes]
            written = ('\n'.join(rows) + '\n\n' + vector['checkpoints'][case['checkpoint']]).encode()
            assert parse(written)[:2] == (index, hashes)
            need(index < parse_checkpoint(vector['checkpoints'][case['checkpoint']])[1], 'TLOG_PROOF_INDEX_RANGE')
        else:
            data = file_bytes(case)
            assert len(data) == case['fileBytes'] and sha(data).hex() == case['fileSha256'], case['id']
            index, hashes, checkpoint, extra = parse(data)
            if case['kind'] == 'verify':
                leaf = bytes.fromhex(case['leafHashHex'])
                need(len(leaf) == 32, 'TLOG_PROOF_LEAF_HASH')
                legacy = count_for(case)
                policy_bytes = vector['policies'][case['policy']].encode()
                policy = shared.parse_policy(policy_bytes, count_ml_dsa_44=legacy)
                code, counted, rejected, _ = shared.check_note(checkpoint, policy, case['settings'])
                if case['id'] == 'tlog-proof-witnesses-stale':
                    assert [line['reason'] for line in rejected] == ['STALE', 'ALGORITHM']
                    including_44 = shared.parse_policy(policy_bytes, count_ml_dsa_44=True)
                    open_code, _, open_rejected, _ = shared.check_note(checkpoint, including_44, case['settings'])
                    assert open_code == case['expected'] and [line['reason'] for line in open_rejected] == ['STALE', 'STALE']
                need(code == 'VALID', code)
                origin, size, node = parse_checkpoint(checkpoint)
                need(index < size, 'TLOG_PROOF_INDEX_RANGE')
                need(included(leaf, index, size, hashes, node), 'TLOG_PROOF_INCLUSION')
                result = {'index': str(index), 'origin': origin, 'size': str(size), 'rootHex': node.hex(),
                          'quorumNone': policy[3] == b'none', 'witnesses': [item['name'] for item in counted]}
    except Refused as error:
        outcome = str(error)
    assert outcome == case['expected'], (case['id'], outcome, case['expected'])
    assert result == case.get('result'), case['id']
    if case['kind'] == 'format' and outcome == 'VALID':
        assert written == file_bytes(case) and sha(written).hex() == case['fileSha256'], case['id']
    kinds[case['kind']] = kinds.get(case['kind'], 0) + 1
print('tlog-proof vectors verified', kinds)
