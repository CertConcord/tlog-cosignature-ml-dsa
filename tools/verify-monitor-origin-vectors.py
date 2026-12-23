"""Independent C2SP origin grammar and monitor path byte replay."""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
vector = json.loads((root / 'vectors/monitor-origin-bounds.json').read_bytes())
source = (root / 'vectors/monitor-checkpoint.json').read_bytes()
assert hashlib.sha256(source).hexdigest() == vector['sources']['monitorVectorSha256']
spaces = {0x20, 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000}
spaces.update(range(0x2000, 0x200B))


def c2sp_origin_bytes(origin):
    if not origin or len(origin.encode('utf-16-be', errors='surrogatepass')) // 2 > 255:
        return None
    for scalar in origin:
        code = ord(scalar)
        if code < 0x20 or code == 0x2B or 0xD800 <= code <= 0xDFFF or code in spaces:
            return None
    encoded = origin.encode('utf-8')
    return encoded if len(encoded) <= 255 else None


paths = {}
for case in vector['cases']:
    origin = bytes.fromhex(case['originUtf16beHex']).decode('utf-16-be', errors='surrogatepass')
    encoded = c2sp_origin_bytes(origin)
    if encoded is None:
        assert case['originUtf8Hex'] is None and case['utf8Bytes'] is None
        assert case['pathAscii'] is None and case['pathAsciiHex'] is None
        assert case['expected'] == 'MONITOR_ORIGIN' and case['clientExpected'] == 'MONITOR_HTTP_URL'
        assert case['sendCount'] == 0
    else:
        path = hashlib.sha256(encoded).hexdigest() + '/checkpoint'
        assert encoded.hex() == case['originUtf8Hex'] and len(encoded) == case['utf8Bytes']
        assert path == case['pathAscii'] and path.encode('ascii').hex() == case['pathAsciiHex']
        assert case['expected'] == 'VALID' and case['clientExpected'] == 'HTTP_404'
        assert case['sendCount'] == 1
        paths[case['id']] = path

assert paths['monitor-origin-composed'] != paths['monitor-origin-decomposed']
assert next(case for case in vector['cases'] if case['id'] == 'monitor-origin-255-byte-multibyte')['utf8Bytes'] == 255
print(f"independent monitor origin replay: {len(vector['cases'])} exact UTF-16 inputs and path/no-send outcomes")
