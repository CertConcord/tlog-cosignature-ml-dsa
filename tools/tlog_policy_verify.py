"""Verifier key, tlog-policy and checkpoint checks shared by the Python verifiers.

Written from C2SP tlog-policy.md at 09f3e519 and signed-note, tlog-checkpoint and
tlog-cosignature v1.1.0, without the Node reference.
"""

import base64
import hashlib
import importlib.util
from pathlib import Path

from pqcrypto.sign import ml_dsa_44, ml_dsa_87

spec = importlib.util.spec_from_file_location('ed25519_verify', Path(__file__).resolve().parent / 'ed25519_verify.py')
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)
sha = lambda data: hashlib.sha256(data).digest()

PRIVATE = b'\xff' + b'certconcord/tlog-ml-dsa-87/v1'
SPKI87 = bytes.fromhex('30820a32300b060960864801650304031303820a2100')
RAW = {'ed25519': 32, 'ml-dsa-44': 1312, 'ml-dsa-87': 2592}
SIG = {'ml-dsa-44': 2420, 'ml-dsa-87': 4627}
LIB = {'ml-dsa-44': ml_dsa_44, 'ml-dsa-87': ml_dsa_87}
SPACES = {0x20, 0x85, 0xa0, 0x1680, *range(0x2000, 0x200b), 0x2028, 0x2029, 0x202f, 0x205f, 0x3000}


class Refused(Exception):
    pass


class Policy(tuple):
    def __new__(cls, logs, witnesses, groups, quorum, count_ml_dsa_44):
        policy = super().__new__(cls, (logs, witnesses, groups, quorum))
        policy.count_ml_dsa_44 = count_ml_dsa_44
        return policy


def need(condition, code):
    if not condition:
        raise Refused(code)


def name_ok(name):
    return (0 < len(name.encode()) <= 255
            and not any(ord(c) < 0x20 or c == '+' or ord(c) in SPACES for c in name))


def strict_base64(text):
    try:
        data = base64.b64decode(text, validate=True)
    except ValueError:
        return None
    return data if base64.b64encode(data).decode() == text else None


def verifier_key(octets, role):
    """Return (name, key id, algorithm, raw key)."""
    parts = octets.split(b'+', 2)
    need(len(parts) == 3, 'VERIFIER_KEY')
    try:
        name, key_id, encoded = parts[0].decode('utf-8'), parts[1].decode('ascii'), parts[2].decode('ascii')
    except UnicodeDecodeError:
        raise Refused('VERIFIER_KEY') from None
    need(name_ok(name), 'VERIFIER_KEY')
    need(len(key_id) == 8 and set(key_id) <= set('0123456789abcdefABCDEF'), 'VERIFIER_KEY')
    data = strict_base64(encoded)
    need(data, 'VERIFIER_KEY')
    if data[0] == 1 and role == 'log':
        algorithm, signature_type = 'ed25519', b'\x01'
    elif data[0] == 6:
        algorithm, signature_type = 'ml-dsa-44', b'\x06'
    elif data.startswith(PRIVATE):
        algorithm, signature_type = 'ml-dsa-87', PRIVATE
    else:
        raise Refused('VERIFIER_KEY_UNSUPPORTED')
    raw = data[len(signature_type):]
    need(len(raw) == RAW[algorithm], 'VERIFIER_KEY')
    if role == 'witness' and algorithm == 'ml-dsa-87':
        expected = sha(b'certconcord/tlog-ml-dsa-87/v1\n' + name.encode() + b'\n' + SPKI87 + raw)[:4]
    else:
        expected = sha(name.encode() + b'\n' + signature_type + raw)[:4]
    need(expected == bytes.fromhex(key_id), 'VERIFIER_KEY_ID')
    return name, expected, algorithm, raw


def parse_policy(data, *, count_ml_dsa_44=False):
    need(type(count_ml_dsa_44) is bool, 'TLOG_POLICY_SETTINGS')
    need(0 < len(data) <= 1048576 and data.endswith(b'\n'), 'TLOG_POLICY_ENCODING')
    allowed = {9, 10, *range(0x20, 0x7f), *range(0x80, 0x100)}
    need(set(data) <= allowed, 'TLOG_POLICY_ENCODING')
    logs, witnesses, groups, used, quorums = [], {}, {}, set(), []
    unsupported = False
    counts = {b'log': 0, b'witness': 0, b'group': 0}

    def key(token, role):
        nonlocal unsupported
        try:
            return verifier_key(token, role)
        except Refused as error:
            if str(error) != 'VERIFIER_KEY_UNSUPPORTED':
                raise
            unsupported = True
            return None

    for line in data[:-1].split(b'\n'):
        words = [word for word in line.replace(b'\t', b' ').split(b' ') if word]
        if not words or words[0][:1] == b'#':
            continue
        keyword, args = words[0], words[1:]
        sizes = {b'log': (1, 2), b'witness': (2, 3), b'group': (3, None), b'quorum': (1, 1)}
        need(keyword in sizes, 'TLOG_POLICY_SYNTAX')
        low, high = sizes[keyword]
        need(len(args) >= low and (high is None or len(args) <= high), 'TLOG_POLICY_SYNTAX')
        if keyword in counts:
            counts[keyword] += 1
            need(counts[keyword] <= 64, 'TLOG_POLICY_LIMIT')
        known = witnesses.keys() | groups.keys()
        if keyword == b'log':
            logs.append(key(args[0], 'log'))
        elif keyword == b'witness':
            need(args[0] != b'none' and args[0] not in known, 'TLOG_POLICY_NAME')
            witnesses[args[0]] = key(args[1], 'witness')
        elif keyword == b'group':
            name, rule, members = args[0], args[1], args[2:]
            need(len(set(members)) == len(members) and set(members) <= known and not used & set(members), 'TLOG_POLICY_NAME')
            need(name != b'none' and name not in known, 'TLOG_POLICY_NAME')
            used |= set(members)
            if rule in (b'any', b'all'):
                threshold = 1 if rule == b'any' else len(members)
            else:
                need(rule.isdigit() and rule[:1] != b'0' and int(rule) <= len(members), 'TLOG_POLICY_THRESHOLD')
                threshold = int(rule)
            groups[name] = (threshold, members)
        else:
            need(not quorums, 'TLOG_POLICY_QUORUM')
            need(args[0] == b'none' or args[0] in known, 'TLOG_POLICY_NAME')
            quorums.append(args[0])
    need(quorums, 'TLOG_POLICY_QUORUM')
    need(not unsupported, 'VERIFIER_KEY_UNSUPPORTED')
    log_keys, witness_keys = [k[2:] for k in logs], [k[2:] for k in witnesses.values()]
    need(len(set(log_keys)) == len(log_keys) and len(set(witness_keys)) == len(witness_keys), 'TLOG_POLICY_DUPLICATE_KEY')
    need(not set(log_keys) & set(witness_keys), 'TLOG_POLICY_KEY_ROLES')
    identities = [k[:2] for k in [*logs, *witnesses.values()]]
    need(len(set(identities)) == len(identities), 'TLOG_POLICY_KEY_AMBIGUOUS')
    return Policy(logs, witnesses, groups, quorums[0], count_ml_dsa_44)


def ml_dsa_verifies(key, origin, size, node, payload, start=0):
    name, _, algorithm, raw = key
    stamp, signature = payload[:8], payload[8:]
    message = (b'subtree/v1\n\0' + bytes([len(name.encode())]) + name.encode() + stamp
               + bytes([len(origin.encode())]) + origin.encode() + start.to_bytes(8, 'big') + size.to_bytes(8, 'big') + node)
    if len(signature) != SIG[algorithm]:
        return False
    try:
        return LIB[algorithm].verify(raw, message, signature) is not False
    except Exception:
        return False


def witnessed(name, groups, counted):
    if name in groups:
        threshold, members = groups[name]
        return sum(witnessed(member, groups, counted) for member in members) >= threshold
    return name in counted


def can_count(policy, key):
    return policy.count_ml_dsa_44 or key[2] == 'ml-dsa-87'


def quorum_met(policy, names):
    _, witnesses, groups, quorum = policy
    eligible = {name for name in names if name in witnesses and can_count(policy, witnesses[name])}
    return quorum == b'none' or witnessed(quorum, groups, eligible)


def reachable_quorum(policy):
    _, witnesses, groups, quorum = policy
    witnesses = {name: key for name, key in witnesses.items() if can_count(policy, key)}
    if quorum == b'none':
        return witnesses, {}
    reachable = set(witnesses)
    usable = {}
    for name, (threshold, members) in groups.items():
        members = [member for member in members if member in reachable]
        if len(members) >= threshold:
            usable[name] = threshold, members
            reachable.add(name)
    need(quorum in reachable, 'TLOG_POLICY_QUORUM_UNREACHABLE')
    return witnesses, usable


def check_note(note, policy, settings):
    """Return (code, counted, not counted, logs)."""
    logs, witnesses, _, _ = policy
    at, skew = settings['at'], settings.get('maxFutureSkew', 30)
    need(logs, 'TLOG_POLICY_NO_LOG')
    text, _, tail = note.partition('\n\n')
    body = text + '\n'
    origin, size, encoded_root, *extensions = text.split('\n')
    size, node = int(size), strict_base64(encoded_root)
    assert len(node) == 32
    rows = tail[:-1].split('\n')
    need(len(rows) <= 64, 'CHECKPOINT_SIGNATURE_LIMIT')
    found = {}
    for row in rows:
        dash, name, encoded = row.split(' ')
        data = strict_base64(encoded)
        assert dash == '\u2014' and len(data) > 4
        need((name, data[:4]) not in found, 'CHECKPOINT_DUPLICATE_SIGNATURE')
        found[(name, data[:4])] = data[4:]
    signed_logs = []
    for key in logs:
        payload = found.get(key[:2])
        if payload is None:
            continue
        if key[2] == 'ed25519':
            need(len(payload) == 64 and ed25519.verify(key[3], body.encode(), payload), 'TLOG_POLICY_LOG_SIGNATURE')
            covers = True
        else:
            stamp = int.from_bytes(payload[:8], 'big')
            need(0 < stamp <= at + skew and ml_dsa_verifies(key, origin, size, node, payload), 'TLOG_POLICY_LOG_SIGNATURE')
            covers = not extensions
        if covers and key[0] == origin:
            signed_logs.append({'keyName': key[0], 'algorithm': key[2]})
    counted, rejected = [], []
    for name, key in witnesses.items():
        payload = found.get(key[:2])
        if payload is None:
            continue
        stamp = int.from_bytes(payload[:8], 'big')
        need(stamp > 0 and ml_dsa_verifies(key, origin, size, node, payload), 'TLOG_POLICY_WITNESS_SIGNATURE')
        entry = {'name': name.decode('latin-1'), 'keyName': key[0], 'algorithm': key[2], 'timestamp': stamp}
        if not can_count(policy, key):
            rejected.append({**entry, 'reason': 'ALGORITHM'})
        elif stamp > at + skew:
            rejected.append({**entry, 'reason': 'FUTURE'})
        elif 'maxAge' in settings and at - stamp > settings['maxAge']:
            rejected.append({**entry, 'reason': 'STALE'})
        else:
            counted.append(entry)
    need(signed_logs, 'TLOG_POLICY_LOG_SIGNATURE_REQUIRED')
    names = {entry['name'].encode('latin-1') for entry in counted}
    code = 'VALID' if quorum_met(policy, names) else 'TLOG_POLICY_QUORUM_NOT_MET'
    return code, counted, rejected, signed_logs
