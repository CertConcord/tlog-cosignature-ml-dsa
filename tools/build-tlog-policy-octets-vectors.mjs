// Freeze policy files with control octets and with the octets of white space outside
// ASCII. The verifier keys come from tlog-policy.json. Nothing is signed.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { expandPolicy } from '../reference/tlog-policy-fixtures.mjs';
import { parseTlogPolicy } from '../reference/tlog-policy.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceBytes = readFileSync(new URL('../vectors/tlog-policy.json', import.meta.url));
const source = JSON.parse(sourceBytes);
const vkeys = Object.fromEntries(['log-ed', 'd44'].map(id => [id, source.vkeys[id]]));
const vector = {
  schemaVersion: 1,
  scope: 'tlog-policy files with control octets and with the octets of white space outside ASCII',
  source: 'C2SP tlog-policy.md at 09f3e519fe79bcbdccadcf821182e3b488a14d71',
  sourceVectors: { 'vectors/tlog-policy.json': sha(sourceBytes) },
  vkeys, cases: [],
};
// Strings hold one character per octet, as in tlog-policy.json. `logUrlHex` is the URL of the log line.
const add = (id, lines, expected, logUrl) => {
  const bytes = expandPolicy(vkeys, { lines });
  let code = 'VALID', policy;
  try { policy = parseTlogPolicy(bytes); } catch (error) { code = error.code; }
  assert.equal(code, expected, id);
  if (logUrl !== undefined) assert.equal(policy.logs[0].url.toString('latin1'), logUrl, id);
  vector.cases.push({ id: 'tlog-policy-octets-' + id, policy: { lines }, policySha256: sha(bytes), expected,
    ...(logUrl === undefined ? {} : { logUrlHex: Buffer.from(logUrl, 'latin1').toString('hex') }) });
};
const L = 'log <log-ed>', W = 'witness A <d44>';
add('control-in-a-comment', [L, '# a\u0001b', W, 'quorum A'], 'TLOG_POLICY_ENCODING');
add('control-in-a-name', [L, 'witness A\u001fB <d44>', 'quorum A\u001fB'], 'TLOG_POLICY_ENCODING');
for (const [id, octet] of [['0b', '\u000b'], ['0c', '\u000c'], ['1f', '\u001f']])
  add(`control-${id}-as-a-separator`, [L, `witness A${octet}<d44>`, 'quorum none'], 'TLOG_POLICY_ENCODING');
add('a0-as-a-separator', [L, 'witness A\u00a0<d44>', 'quorum none'], 'TLOG_POLICY_SYNTAX');
add('c285-as-a-separator', [L, 'witness A\u00c2\u0085<d44>', 'quorum none'], 'TLOG_POLICY_SYNTAX');
add('e38080-alone-on-a-line', [L, '\u00e3\u0080\u0080', W, 'quorum A'], 'TLOG_POLICY_SYNTAX');
for (const [id, octets] of [['c285', '\u00c2\u0085'], ['c2a0', '\u00c2\u00a0'], ['e38080', '\u00e3\u0080\u0080']]) {
  const url = 'https://log.example/x' + octets;
  add(`log-url-ends-with-${id}`, [`${L} ${url}`, W, 'quorum A'], 'VALID', url);
}

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/tlog-policy-octets.json', import.meta.url), text);
console.log('tlog-policy-octets vectors', vector.cases.length, sha(text), text.length);
