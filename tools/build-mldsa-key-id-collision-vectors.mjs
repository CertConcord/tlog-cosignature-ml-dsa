// Freeze four-byte C2SP key ID collisions between ML-DSA keys of one name.
// Usage: node tools/build-mldsa-key-id-collision-vectors.mjs [test-keys.json]
// Without a file the colliding test keys are found by a birthday search over about
// 90,000 keys per parameter set. Private keys are never written to the vector file.
// ML-DSA-44 signatures stand for an external log or witness; the signature that the
// add-checkpoint service emits is ML-DSA-87.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { processAddCheckpoint } from '../reference/add-checkpoint.mjs';
import { mlDsa44C2spKeyID, mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { subtreeInput } from '../reference/extension.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const collidingName = 'log.example/mldsa-collision';
const witnessedOrigin = 'other-log.example/mldsa-collision';
const serviceName = 'witness.example/mldsa-collision';
const at = 1700000100, timestamp = 1700000000n;
const leaf = 'certconcord-mldsa-key-id-collision-leaf-v1';
const root = createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(leaf, 'ascii')])).digest();
const level = key => Number(key.asymmetricKeyType.slice(-2));
const keyID = (name, key) => (level(key) === 44 ? mlDsa44C2spKeyID : mlDsa87C2spKeyID)(name, createPublicKey(key));

function search() {
  const seen = { 44: new Map(), 87: new Map() }, found = {};
  while (!(found['44-44'] && found['87-87'] && found['44-87'])) for (const bits of [44, 87]) {
    const { privateKey } = generateKeyPairSync(`ml-dsa-${bits}`);
    const id = keyID(collidingName, privateKey).readUInt32BE(0);
    if (seen[bits].has(id)) found[`${bits}-${bits}`] ??= [seen[bits].get(id), privateKey];
    const other = seen[bits === 44 ? 87 : 44].get(id);
    if (other) found['44-87'] ??= bits === 87 ? [other, privateKey] : [privateKey, other];
    seen[bits].set(id, privateKey);
  }
  return found;
}
const load = path => Object.fromEntries(Object.entries(JSON.parse(readFileSync(path))).map(([pair, items]) =>
  [pair, items.map(item => createPrivateKey({ key: Buffer.from(item, 'hex'), format: 'der', type: 'pkcs8' }))]));
const pairs = process.argv[2] ? load(process.argv[2]) : search();

const privateKeys = {};
for (const pair of ['44-44', '87-87', '44-87']) {
  const [a, b] = pairs[pair];
  assert.equal(`${level(a)}-${level(b)}`, pair);
  assert(keyID(collidingName, a).equals(keyID(collidingName, b)));
  assert(!createPublicKey(a).equals(createPublicKey(b)));
  privateKeys[`${pair}/a`] = a;
  privateKeys[`${pair}/b`] = b;
}
privateKeys.service = generateKeyPairSync('ml-dsa-87').privateKey;
privateKeys.witnessedLog = generateKeyPairSync('ml-dsa-87').privateKey;

const cosign = (label, name, origin, time) => sign(null, subtreeInput({ name, origin, start: 0n, end: 1n, root, timestamp: time }),
  { key: privateKeys[label], context: Buffer.alloc(0) });
const line = (label, name, origin) => {
  const stamp = Buffer.alloc(8); stamp.writeBigUInt64BE(timestamp);
  return `\u2014 ${name} ${Buffer.concat([keyID(name, privateKeys[label]), stamp, cosign(label, name, origin, timestamp)]).toString('base64')}\n`;
};
const note = (origin, lines) => `${origin}\n1\n${root.toString('base64')}\n\n${lines.join('')}`;
const wires = {}, services = {}, cases = [];
const add = item => cases.push(item);

// Log keys: two admitted keys of one origin share a key ID.
for (const pair of ['44-44', '87-87', '44-87']) {
  const lines = { a: line(`${pair}/a`, collidingName, collidingName), b: line(`${pair}/b`, collidingName, collidingName) };
  for (const signer of ['a', 'b']) wires[`log-${pair}-${signer}`] = `old 0\n\n${note(collidingName, [lines[signer]])}`;
  wires[`log-${pair}-both`] = `old 0\n\n${note(collidingName, [lines.a, lines.b])}`;
  for (const signer of ['a', 'b']) {
    const wire = `log-${pair}-${signer}`, emitted = cosign('service', serviceName, collidingName, BigInt(at));
    const result = processAddCheckpoint(wires[wire], { name: serviceName, publicKey: createPublicKey(privateKeys.service), at,
      latest: () => ({ size: 0n, timestamp: 0n }), sign: () => emitted,
      logKeys: () => [{ name: collidingName, publicKey: createPublicKey(privateKeys[`${pair}/${signer}`]) }] });
    assert.equal(result.status, 200, wire);
    services[wire] = { responseUtf8Hex: Buffer.from(result.body, 'utf8').toString('hex'),
      monitorNoteSha256: sha(Buffer.from(result.record.monitorNote, 'utf8')) };
  }
  for (const [short, entry] of [['text', 'processAddCheckpoint'], ['bytes', 'processAddCheckpointBytes']]) {
    const log = (id, registered, signer, expected, signerCalls, control) => add({ id: `key-id-collision-log-${pair}-${short}-${id}`, entry,
      wire: `log-${pair}-${signer}`, registered: registered.map(item => `${pair}/${item}`), expected, signerCalls, requests: 0,
      ...(control ? { control: `key-id-collision-log-${pair}-${short}-${control}` } : {}) });
    for (const [signer, other] of [['a', 'b'], ['b', 'a']]) {
      log(`only-${signer}-signed-by-${signer}`, [signer], signer, 'HTTP_200', 1);
      log(`only-${other}-signed-by-${signer}`, [other], signer, 'HTTP_403', 0, `only-${signer}-signed-by-${signer}`);
      log(`a-then-b-signed-by-${signer}`, ['a', 'b'], signer, 'HTTP_403', 0, `only-${signer}-signed-by-${signer}`);
      log(`b-then-a-signed-by-${signer}`, ['b', 'a'], signer, 'HTTP_403', 0, `only-${signer}-signed-by-${signer}`);
      log(`only-${signer}-both-lines`, [signer], 'both', 'HTTP_400', 0, `only-${signer}-signed-by-${signer}`);
    }
    log('a-then-b-both-lines', ['a', 'b'], 'both', 'HTTP_400', 0, 'only-a-signed-by-a');
    log('b-then-a-both-lines', ['b', 'a'], 'both', 'HTTP_400', 0, 'only-b-signed-by-b');
  }
}

// External ML-DSA-44 witness: the registered key is a, the colliding key is b.
wires['witness-add-request'] = `old 0\n\n${note(witnessedOrigin, [line('witnessedLog', witnessedOrigin, witnessedOrigin)])}`;
const logLine = line('witnessedLog', witnessedOrigin, witnessedOrigin);
for (const pair of ['44-44', '44-87']) {
  for (const signer of ['a', 'b']) {
    const cosignature = line(`${pair}/${signer}`, collidingName, witnessedOrigin);
    wires[`witness-${pair}-${signer}-line`] = cosignature;
    wires[`witness-${pair}-${signer}-subtree`] = `subtree 0 1\n${root.toString('base64')}\n\n${note(witnessedOrigin, [cosignature])}`;
    wires[`witness-${pair}-${signer}-monitor`] = note(witnessedOrigin, [logLine, cosignature]);
    wires[`witness-${pair}-${signer}-response`] = cosign(`${pair}/${signer}`, collidingName, witnessedOrigin, 0n).toString('base64') + '\n';
  }
  const wrongLength = pair === '44-87';
  const witness = (entry, stage, signer, wire, expected, requests, response) => add({
    id: `key-id-collision-witness-${pair}-${entry}${stage}-signed-by-${signer}`, entry, wire, ...(response ? { response } : {}),
    registered: [`${pair}/a`], expected, signerCalls: 0, requests,
    ...(signer === 'b' ? { control: `key-id-collision-witness-${pair}-${entry}${stage}-signed-by-a` } : {}) });
  for (const signer of ['a', 'b']) {
    const bad = signer === 'b', name = kind => `witness-${pair}-${signer}-${kind}`;
    for (const entry of ['verifySubtreeCheckpoint', 'verifySubtreeRequest'])
      witness(entry, '', signer, name('subtree'), bad ? 'CHECKPOINT_SIGNATURE' : 'VALID', 0);
    for (const entry of ['verifySubtreeResponse', 'postSignSubtree']) {
      const sent = entry === 'postSignSubtree' ? 1 : 0;
      witness(entry, '-checkpoint', signer, name('subtree'), bad ? 'CHECKPOINT_SIGNATURE' : 'VALID', bad ? 0 : sent, `witness-${pair}-a-response`);
      witness(entry, '-response', signer, `witness-${pair}-a-subtree`,
        bad ? (wrongLength ? 'SUBTREE_SIGNATURE_LENGTH' : 'SUBTREE_SIGNATURE') : 'VALID', sent, name('response'));
    }
    witness('postAddCheckpoint', '', signer, 'witness-add-request', bad ? 'ADD_CHECKPOINT_SIGNATURE' : 'VALID', 1, name('line'));
    witness('getMonitorCheckpoint', '', signer, name('monitor'), bad ? 'MONITOR_WITNESS_SIGNATURE' : 'VALID', 1);
  }
}

const vector = {
  schemaVersion: 1,
  scope: 'Two ML-DSA public keys of one name share a four-byte C2SP key ID; component-emitted signatures are ML-DSA-87',
  source: { checkpoint: 'c2spCheckpoint', signedNote: 'c2spNote' },
  collidingName, witnessedOrigin, serviceName, leafAscii: leaf, rootHex: root.toString('hex'), size: 1,
  timestamp: Number(timestamp), at, maxFutureSkew: 30,
  keys: Object.fromEntries(Object.entries(privateKeys).map(([label, key]) => [label, {
    spkiHex: createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('hex'),
    ...(label === 'service' ? {} : { keyIDHex: keyID(label === 'witnessedLog' ? witnessedOrigin : collidingName, key).toString('hex') }) }])),
  wires: Object.fromEntries(Object.entries(wires).map(([id, text]) => {
    const bytes = Buffer.from(text, 'utf8');
    return [id, { utf8Hex: bytes.toString('hex'), bytes: bytes.length, sha256: sha(bytes) }];
  })),
  services, cases,
};
writeFileSync(new URL('../vectors/mldsa-key-id-collision.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('ML-DSA key ID collision vectors', cases.length);
