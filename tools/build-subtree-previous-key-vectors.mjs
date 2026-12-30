// Freeze sign-subtree exchanges of a witness that changes its key. The ML-DSA-87 key pair w1
// and w1-new and every ML-DSA-44 signature come from subtree-collect.json. The two new
// signatures are by a new ML-DSA-87 key that exists in memory only.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { cosignatureLine } from '../reference/add-checkpoint.mjs';
import { mlDsa87KeyID, subtreeInput, verifyCosignature } from '../reference/extension.mjs';
import { entries, materials, payloadOf, requestOf, runCase, runCollect, sha, sourcePaths, withoutSetting } from '../reference/subtree-previous-key-fixtures.mjs';

const vector = {
  schemaVersion: 1,
  scope: 'sign-subtree exchanges of a witness that signs with its new key and with its previous one',
  source: 'C2SP tlog-witness, sign-subtree; the setting previousKey is of this component',
  sourceVectors: Object.fromEntries(sourcePaths.map(path => [path, sha(readFileSync(new URL('../' + path, import.meta.url)))])),
  keys: {}, lines: {}, signatures: {}, cases: [], collectCases: [],
};
const stored = materials(vector);

// The new key of the ML-DSA-44 witness signs its stored checkpoint and the subtree [0, 1).
const pair = generateKeyPairSync('ml-dsa-87'), { name } = stored.keys.witness44;
const { origin, size, rootHex } = stored.checkpoints.one;
const context = timestamp => ({ name, origin, start: 0n, end: BigInt(size), root: Buffer.from(rootHex, 'hex'), timestamp });
const signed = timestamp => sign(null, subtreeInput(context(timestamp)), { key: pair.privateKey, context: Buffer.alloc(0) });
const time = 1700000050n;
vector.keys['witness44-new'] = { role: 'witness', name, algorithm: 'ml-dsa-87', spkiHex: pair.publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
vector.lines['one-witness44-new'] = { key: 'witness44-new', checkpoint: 'one', timestamp: String(time), text: cosignatureLine(context(time), signed(time),
  { publicKey: pair.publicKey, keyID: mlDsa87KeyID(name, pair.publicKey), signatureLength: 4627, verify: verifyCosignature }) };
vector.signatures['witness44-new-0-1'] = { key: 'witness44-new', checkpoint: 'one', start: '0', end: '1', base64: signed(0n).toString('base64') };

// Lines made from stored ones: the key ID of one and the rest of another, or a changed last octet.
const all = () => materials(vector);
const splice = (id, idFrom, restFrom) => {
  const { lines } = all(), [, lineName] = lines[idFrom].text.split(' ');
  const payload = Buffer.concat([payloadOf(lines[idFrom].text).subarray(0, 4), payloadOf(lines[restFrom].text).subarray(4)]);
  vector.lines[id] = { idFrom, restFrom, text: `\u2014 ${lineName} ${payload.toString('base64')}\n` };
};
splice('n13-w1-id-new-rest', 'n13-w1', 'n13-w1-new');
splice('n13-w1-new-id-old-rest', 'n13-w1-new', 'n13-w1');
splice('one-witness44-id-new-rest', 'one-witness44', 'one-witness44-new');
splice('one-witness44-new-id-old-rest', 'one-witness44-new', 'one-witness44');
const damaged = payloadOf(all().lines['one-witness44'].text);
damaged[damaged.length - 1] ^= 1;
vector.lines['one-witness44-damaged'] = { damagedFrom: 'one-witness44', text: `\u2014 ${name} ${damaged.toString('base64')}\n` };

const add = (id, item) => {
  id = 'subtree-previous-key-' + id;
  assert(!vector.cases.some(other => other.id === id), id);
  const outcome = runCase(all(), item, entries.text), without = runCase(all(), withoutSetting(item), entries.text);
  vector.cases.push({ id, ...item, requestSha256: sha(requestOf(all(), item)), ...outcome, withoutSetting: without.expected });
};
// Old and new key are both ML-DSA-87, or the old one is ML-DSA-44.
const from87 = { checkpoint: 'n13', start: '8', end: '13', key: 'w1-new', sign: 'w1-new-8-13', previous: 'w1', previousSign: 'w1-8-13' };
const from44 = { checkpoint: 'one', start: '0', end: '1', key: 'witness44-new', sign: 'witness44-new-0-1', previous: 'witness44', previousSign: 'witness44-0-1' };
const old87 = { ...from87, line: 'n13-w1' }, new87 = { ...from87, line: 'n13-w1-new' };
const old44 = { ...from44, line: 'one-witness44' }, new44 = { ...from44, line: 'one-witness44-new' };
add('mldsa87-old-line', old87);
add('mldsa87-new-line', new87);
add('mldsa44-old-line', old44);
add('mldsa44-new-line', new44);
// A line that no key of the witness signed.
add('line-of-a-third-key', { ...old87, previous: 'witness44' });
add('line-of-another-witness', { ...from87, line: 'n13-w2' });
add('mldsa87-old-id-with-a-signature-of-the-new-key', { ...from87, line: 'n13-w1-id-new-rest' });
add('mldsa87-new-id-with-a-signature-of-the-old-key', { ...from87, line: 'n13-w1-new-id-old-rest' });
add('mldsa44-old-id-with-a-signature-of-the-new-key', { ...from44, line: 'one-witness44-id-new-rest' });
add('mldsa44-new-id-with-a-signature-of-the-old-key', { ...from44, line: 'one-witness44-new-id-old-rest' });
add('mldsa87-old-line-damaged', { ...from87, line: 'n13-w1-damaged' });
add('mldsa87-old-line-with-timestamp-zero', { ...from87, line: 'n13-w1-zero' });
add('mldsa87-old-line-in-the-future', { ...from87, line: 'n13-w1-future' });
add('mldsa44-old-line-damaged', { ...from44, line: 'one-witness44-damaged' });
add('mldsa44-old-line-in-the-future', { ...old44, at: 1700000019 });
add('mldsa44-old-line-at-the-time-limit', { ...old44, at: 1700000020 });
// Other faults of a request with a valid line of the old key.
add('old-line-and-a-wrong-proof', { ...old87, change: 'proof' });
add('old-line-and-an-unknown-origin', { ...old87, unknownOrigin: true });
add('old-line-and-an-extension-line', { ...from87, checkpoint: 'x13', line: 'x13-w1' });
add('two-lines', { ...old87, change: 'second-line' });
add('malformed-request', { ...old87, change: 'keyword' });
// Signers.
add('mldsa87-old-signer-gives-a-signature-of-the-new-key', { ...old87, previousSign: 'w1-new-8-13' });
add('mldsa87-new-signer-gives-a-signature-of-the-old-key', { ...new87, sign: 'w1-8-13' });
add('mldsa44-old-signer-gives-a-signature-of-the-new-key', { ...old44, previousSign: 'witness44-new-0-1' });
add('mldsa44-new-signer-gives-a-signature-of-the-old-key', { ...new44, sign: 'witness44-0-1' });
add('old-signer-signs-another-range', { ...old87, previousSign: 'w1-0-8' });
add('old-signer-throws', { ...old87, previousSign: 'throws' });
// Forms of the setting. The request is valid under the new key.
add('same-key-twice', { ...new87, previous: 'w1-new', previousSign: 'w1-new-8-13' });
add('same-key-id', { ...new87, key: 'hint-first', previous: 'hint-second' });
add('ed25519-previous-key', { ...new87, previous: 'ed25519' });
add('previous-key-is-null', { ...new87, previous: null, previousSign: undefined });
add('previous-key-without-a-signer', { ...new87, form: 'no-signer' });
add('previous-key-is-a-proxy', { ...new87, form: 'proxy' });
add('public-key-is-a-proxy', { ...new87, form: 'proxy-of-the-key' });
add('wrong-setting-and-a-malformed-request', { ...new87, previous: null, previousSign: undefined, change: 'keyword' });

// Readers that list the old key, the new key or both. The checkpoint has a line of each.
const collect = async (id, item) => {
  const definition = { id: 'subtree-previous-key-collect-' + id, ...item };
  const { outcome } = await runCollect(all(), definition);
  vector.collectCases.push({ ...definition, expected: outcome.quorumMet ? 'QUORUM' : 'NO_QUORUM', ...outcome });
};
const both = (oldKey, newKey) => [`witness old <${oldKey}> <url:a>`, `witness new <${newKey}> <url:a>`, 'group g any old new', 'quorum g'];
const readers = { old: (oldKey, _) => [`witness old <${oldKey}> <url:a>`, 'quorum old'], new: (_, newKey) => [`witness new <${newKey}> <url:a>`, 'quorum new'], both };
for (const [kind, item, logKey, lines] of [['mldsa87', from87, 'log', ['n13', 'n13-w1', 'n13-w1-new']], ['mldsa44', from44, 'log44', ['one', 'one-witness44', 'one-witness44-new']]])
  for (const [reader, policy] of Object.entries(readers)) {
    const base = { ...item, lines, policy: [`log <${logKey}>`, ...policy(item.previous, item.key)] };
    await collect(`${kind}-reader-lists-${reader}`, base);
    await collect(`${kind}-reader-lists-${reader}-without-the-setting`, withoutSetting(base));
  }

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/subtree-previous-key.json', import.meta.url), text);
for (const item of [...vector.cases, ...vector.collectCases]) console.log(item.id.slice(21), item.withoutSetting ?? '', item.expected, item.calls.join(), (item.witnesses ?? []).join('; '));
console.log('subtree-previous-key vectors', vector.cases.length, vector.collectCases.length, sha(text), text.length);
