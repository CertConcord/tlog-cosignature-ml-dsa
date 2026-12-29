#!/usr/bin/env python3
"""Independently check vectors/tlog-callback-faults.json.

Derives with an own model, from the function, the state, the count, `repeat` and the fault of
each case, which error the call has, which members that error has and which methods of the
store are called. Each red control changes one rule and must change exactly the cases that its
condition names.

One limit: the model of the files of an append holds for trees in which no tile that an append
continues is full, which is so for every state of these cases.
"""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
raw = (root / 'vectors/tlog-callback-faults.json').read_bytes()
assert raw.endswith(b'\n') and b'\r' not in raw
vector = json.loads(raw)
sha = lambda data: hashlib.sha256(data).digest()


def tree_root(size):
    leaves = [sha(b'\0' + f"{vector['recordPrefixAscii']}{i}".encode()) for i in range(size)]

    def of(lo, hi):
        if hi - lo == 1:
            return leaves[lo]
        half = 1 << (hi - lo - 1).bit_length() - 1
        return sha(b'\1' + of(lo, lo + half) + of(lo + half, hi))

    return of(0, size) if size else sha(b'')


state_of = lambda size: {'size': str(size), 'rootHex': tree_root(size).hex()}


def old_files(size):
    """The partial tile of each level and the partial entry bundle."""
    return sum(1 for level in range(8) if (size >> 8 * level) % 256) + (1 if size % 256 else 0)


def new_files(size, count):
    chunks = lambda old, added: (old + added + 255) // 256
    total = chunks(size % 256, count)
    for level in range(8):
        added = (size + count >> 8 * level) - (size >> 8 * level)
        if added:
            total += chunks((size >> 8 * level) % 256, added)
    return total


# The values that a case names. NOTHING is JavaScript's undefined; an object stands for each value that is no text, number or bytes.
NOTHING, OBJECT = object(), object()
VALUES = {'number': 5, 'empty-text': '', 'text': 'wrong', 'time-as-text': '1700000300', 'true': True, 'null': None, 'undefined': NOTHING, 'zero': 0,
          'seventeen': 17, 'negative': -1, 'fraction': 1.5, 'object': OBJECT, 'proxy-of-bytes': OBJECT, 'array-like': OBJECT, 'string-object': OBJECT,
          'bytes': b'tile/0/000.p/3', 'same-key': OBJECT}
FILES = 2  # The files of a damaged state.


def is_setting(member, name, drop):
    """Whether the named value can stand for this member. No named value is a key or a function."""
    value = VALUES[name]
    if member == 'attempts':
        return value is NOTHING or type(value) is int and 1 <= value <= (17 if drop == '17 attempts are allowed' else 16)
    if member == 'origin':
        return type(value) is str and value != ''
    assert member in ('publicKey', 'sign', 'clock', 'previousKey', 'record'), member
    return member in ('previousKey', 'record') and value is NOTHING


def is_time(fault, drop):
    if fault['how'] != 'returns':
        assert fault['how'] in ('throws', 'rejects', 'resolves', 'thenable')
        return False
    value = VALUES[fault['value']]
    return type(value) is int and value >= (0 if drop == 'zero is a time' else 1)


def is_bad_entry(bad, count, limit):
    assert bad['how'] in ('getter', 'hole', 'transferred', 'type', 'long')
    if bad['how'] == 'type':
        return type(VALUES[bad['value']]) is not bytes
    return bad['how'] != 'long' or bad['bytes'] > limit


def is_bad_list(fault, drop):
    """Whether the two files of the state cannot be read. Their paths are right unless the fault names one."""
    if fault['how'] == 'proxy':
        return drop != 'a Proxy of the files is read'
    if not 0 <= fault['index'] < FILES:
        return False
    if fault['how'] == 'hole':
        return drop != 'a hole in the files is skipped'
    assert fault['how'] == 'path' and VALUES[fault['value']] != 'tile/0/000.p/3'
    return True


def derive(case, drop=None):
    fault, count, size = case['fault'], case['count'], int(case['state']['size'])
    at, commit, repeat = fault['at'], case['function'] == 'commitAppend', case.get('repeat')
    answer, calls = {}, []
    if at in ('settings', 'settings-value'):
        assert commit
        if at == 'settings' and 'thrown' not in fault and is_setting(fault['member'], fault['value'], drop):
            return None
        assert at == 'settings' or VALUES[fault['value']] in (None, NOTHING)
        answer['expected'] = 'TLOG_COMMIT_SETTINGS'
    elif at == 'entries':
        # A getter that throws, a hole, a value of another type and a view of a transferred buffer give no entry.
        limit = 0x10000 if drop == '65536 bytes are an entry' else 0xffff
        named = [bad['index'] for bad in fault['bad'] if 0 <= bad['index'] < count and is_bad_entry(bad, count, limit)]
        if not named:
            return None
        start = 0 if commit or drop == 'appendEntries counts from zero' else size
        answer['expected'] = 'TLOG_TILES_ENTRIES'
        answer['index'] = str(start + (max(named) if drop == 'the last bad entry is named' else min(named)))
    elif at == 'array':
        answer['expected'] = 'TLOG_TILES_INPUT'
        if drop == 'a bad array is named by an index':
            answer['index'] = '0'
    elif at == 'files':
        assert commit
        if not is_bad_list(fault, drop):
            return None
        answer['expected'], calls = 'TLOG_COMMIT_READ', ['read']
    else:
        assert at == 'clock' and commit
        if is_time(fault, drop):
            return None
        answer['expected'] = 'TLOG_COMMIT_CLOCK'
        # The old files are checked against the root also if there is nothing to add.
        files = 0 if drop == 'old files are not read without entries' and not count else old_files(size)
        append = ['replace', *['writeFile'] * new_files(size, count), 'replace'] if count else []
        calls = ['read', *['readFile'] * files, *append, 'read']
        answer['entries'] = 'COMMITTED' if count else 'NOT_COMMITTED'
        if count and drop != 'a clock failure has no new size':
            answer['size'] = str(size + count)
    if commit and at != 'clock':
        answer['entries'] = 'NOT_COMMITTED'
        if at == 'settings' and fault['member'] == 'repeat':
            # It is not known what the caller repeats.
            if drop != 'a getter of repeat is like any other':
                answer['entries'] = 'UNKNOWN'
        elif at == 'settings-value':
            if drop == 'no settings may have hidden a repeat':
                answer['entries'] = 'UNKNOWN'
        elif repeat is not None and drop != 'repeat does not make the result unknown':
            previous = repeat['previous']
            answer['entries'] = 'UNKNOWN'
            answer['previous'] = None if previous is None else state_of(int(previous))
    answer['calls'] = calls
    return answer


FIELDS = ('expected', 'entries', 'previous', 'size', 'index', 'calls')
PREFIX = 'tlog-callback-faults-'
RULES = {'settings': 'A', 'settings-value': 'A', 'entries': 'B', 'array': 'B', 'files': 'C', 'clock': 'D'}
THROWN = {'error', 'frozen-error', 'error-with-own-members', 'text', 'zero', 'null', 'undefined', 'object-without-prototype'}
stored = lambda case: {field: case[field] for field in FIELDS if field in case}
short = lambda case: case['id'].removeprefix(PREFIX)

key = vector['keys']['new']
assert key['algorithm'] == 'ml-dsa-87' and key['name'] == vector['origin']
assert key['spkiHex'].startswith('30820a32300b060960864801650304031303820a2100') and len(bytes.fromhex(key['spkiHex'])) == 22 + 2592
assert vector['emptyRootHex'] == sha(b'').hex()
assert len({case['id'] for case in vector['cases']}) == len(vector['cases']) and 60 <= len(vector['cases']) <= 110
for case in vector['cases']:
    assert case['id'].startswith(PREFIX)
    assert case['state'] == state_of(int(case['state']['size'])), case['id']
    assert derive(case) == stored(case), (case['id'], derive(case), stored(case))

by_rule = {rule: [case for case in vector['cases'] if RULES[case['fault']['at']] == rule] for rule in 'ABCD'}
for rule, cases in by_rule.items():
    assert {'repeat' in case for case in cases} == {True, False}, rule
    assert any(case['count'] for case in cases) and any(not case['count'] for case in cases), rule
    if rule != 'C':
        used = {item.get('thrown') for case in cases for item in [case['fault'], *case['fault'].get('bad', [])]}
        assert used >= THROWN, (rule, THROWN - used)

changed = lambda rule: {short(case) for case in vector['cases'] if derive(case, rule) != stored(case)}
where = lambda test: {short(case) for case in vector['cases'] if test(case, case['fault'])}
controls = {
    'a hole in the files is skipped': where(lambda case, fault: fault['at'] == 'files' and fault['how'] == 'hole'),
    'a Proxy of the files is read': where(lambda case, fault: fault['at'] == 'files' and fault['how'] == 'proxy'),
    'zero is a time': where(lambda case, fault: fault['at'] == 'clock' and fault.get('value') == 'zero'),
    '17 attempts are allowed': where(lambda case, fault: fault.get('member') == 'attempts' and fault.get('value') == 'seventeen'),
    'repeat does not make the result unknown': where(lambda case, fault: 'repeat' in case and fault['at'] != 'clock'),
    'a getter of repeat is like any other': where(lambda case, fault: fault.get('member') == 'repeat'),
    'no settings may have hidden a repeat': where(lambda case, fault: fault['at'] == 'settings-value'),
    'appendEntries counts from zero': where(lambda case, fault: case['function'] == 'appendEntries' and fault['at'] == 'entries' and case['state']['size'] != '0'),
    'the last bad entry is named': where(lambda case, fault: len(fault.get('bad', [])) > 1),
    '65536 bytes are an entry': where(lambda case, fault: fault['at'] == 'entries' and min(fault['bad'], key=lambda bad: bad['index'])['how'] == 'long'),
    'a bad array is named by an index': where(lambda case, fault: fault['at'] == 'array'),
    'a clock failure has no new size': where(lambda case, fault: fault['at'] == 'clock' and case['count'] > 0),
    'old files are not read without entries': where(lambda case, fault: fault['at'] == 'clock' and case['count'] == 0 and case['state']['size'] != '0'),
}
for rule, expected in controls.items():
    assert changed(rule) == expected and expected, (rule, sorted(changed(rule) ^ expected))
# With a right value in the place of the fault, or a fault outside the list, the model gives no error.
for name, change in [('clock-gives-zero', {'value': 'number'}), ('wrong-attempts-zero', {'value': 'number'}), ('wrong-origin', {'value': 'text'}),
                     ('files-hole-first', {'index': FILES}), ('entry-hole-first', {'bad': [{'index': 2, 'how': 'hole'}]}),
                     ('entry-text-first', {'bad': [{'index': 0, 'how': 'type', 'value': 'bytes'}]})]:
    case = next(case for case in vector['cases'] if short(case) == name)
    assert derive({**case, 'fault': {**case['fault'], **change}}) is None, name
print(f"{len(vector['cases'])} cases ({', '.join(f'{rule} {len(cases)}' for rule, cases in by_rule.items())}), {len(controls)} red controls")
