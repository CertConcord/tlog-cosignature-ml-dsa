// Freeze exact UTF-16 inputs, valid UTF-8 path bytes and invalid no-send outcomes.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const source = readFileSync(new URL('../vectors/monitor-checkpoint.json', import.meta.url));
const sha = value => createHash('sha256').update(value).digest('hex');
const utf16be = value => {
  const bytes = Buffer.alloc(value.length * 2);
  for (let i = 0; i < value.length; i++) bytes.writeUInt16BE(value.charCodeAt(i), i * 2);
  return bytes.toString('hex');
};
const inputs = [
  { id: 'monitor-origin-ascii', origin: 'log.example/monitored', valid: true },
  { id: 'monitor-origin-255-byte-multibyte', origin: 'ü'.repeat(127) + 'x', valid: true },
  { id: 'monitor-origin-composed', origin: 'log.example/ä', valid: true },
  { id: 'monitor-origin-decomposed', origin: 'log.example/a\u0308', valid: true },
  { id: 'monitor-origin-unpaired-surrogate', origin: 'log.\ud800', valid: false },
  { id: 'monitor-origin-plus', origin: 'log+bad', valid: false },
  { id: 'monitor-origin-unicode-space', origin: 'log\u00a0bad', valid: false },
  { id: 'monitor-origin-control', origin: 'log\ninside', valid: false },
  { id: 'monitor-origin-256-ascii-bytes', origin: 'a'.repeat(256), valid: false },
  { id: 'monitor-origin-256-multibyte-bytes', origin: 'ü'.repeat(128), valid: false },
];
const cases = inputs.map(({ id, origin, valid }) => {
  const utf8 = valid ? Buffer.from(origin, 'utf8') : null;
  const pathAscii = utf8 === null ? null : `${sha(utf8)}/checkpoint`;
  return { id, originUtf16beHex: utf16be(origin), originUtf8Hex: utf8?.toString('hex') ?? null,
    utf8Bytes: utf8?.length ?? null, pathAscii, pathAsciiHex: pathAscii === null ? null : Buffer.from(pathAscii).toString('hex'),
    expected: valid ? 'VALID' : 'MONITOR_ORIGIN', clientExpected: valid ? 'HTTP_404' : 'MONITOR_HTTP_URL',
    sendCount: valid ? 1 : 0 };
});
const vector = { schemaVersion: 1, wireProfile: 'C2SP-20261007-MLDSA87-v2',
  sources: { monitorVectorSha256: sha(source) }, cases };
writeFileSync(new URL('../vectors/monitor-origin-bounds.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('monitor origin vectors', cases.map(item => `${item.id}:${item.sendCount}`).join(' '));
