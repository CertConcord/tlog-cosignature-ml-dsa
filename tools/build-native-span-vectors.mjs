import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const sha = value => createHash('sha256').update(value).digest('hex');
const load = path => {
  const raw = readFileSync(new URL(path, root));
  return { value: JSON.parse(raw), sha256: sha(raw) };
};
const prefix = load('vectors/prefix.json');
const proof = load('vectors/proof-buffer.json');
const log = load('vectors/log-key-id-buffer.json');
const response = load('vectors/response-buffer.json');
const input = Buffer.from(prefix.value.input, 'hex');
const request = Buffer.from(proof.value.wires.one.hex, 'hex');
const logNote = Buffer.from(log.value.checkpointWire);
const responseWire = Buffer.from(response.value.wires.valid.hex, 'hex');
const entries = [
  { id: 'key-hint', sourceHex: prefix.value.keyHint, output: 'SPKI_SELECTED', outputSha256: sha(Buffer.from(prefix.value.spki, 'hex')), error: 'NOTE_KEY_ID' },
  { id: 'context-root', sourceHex: prefix.value.context.root, output: 'INPUT', outputBytes: input.length, outputSha256: sha(input), error: 'SUBTREE_CONTEXT' },
  { id: 'signature-verify', sourceHex: prefix.value.signature, output: 'VERIFIED', outputSha256: sha(Buffer.from(prefix.value.signature, 'hex')), error: 'INVALID' },
  { id: 'request-root', sourceHex: Buffer.from(request.toString('utf8').split('\n')[1], 'base64').toString('hex'), output: 'REQUEST', outputBytes: request.length, outputSha256: sha(request), error: 'SUBTREE_REQUEST' },
  { id: 'request-proof', sourceHex: proof.value.hashes.a, output: 'REQUEST', outputBytes: request.length, outputSha256: sha(request), error: 'SUBTREE_REQUEST' },
  { id: 'checkpoint-key-id', sourceHex: log.value.inputs.valid.hex, output: 'CHECKPOINT', outputBytes: logNote.length, outputSha256: sha(logNote), error: 'CHECKPOINT_LOG_KEY' },
  { id: 'response-signature', sourceHex: response.value.signatures.original, output: 'RESPONSE', outputBytes: responseWire.length, outputSha256: sha(responseWire), error: 'SUBTREE_SIGNATURE_LENGTH' }
].map(entry => ({ ...entry, sourceBytes: entry.sourceHex.length / 2, sourceSha256: sha(Buffer.from(entry.sourceHex, 'hex')) }));
const vectors = {
  schemaVersion: 1,
  profile: 'C2SP-20261007-MLDSA87-v2',
  base: 'd1b8829b88896dfc0c19a794e11cb2d05ad3920e',
  sources: {
    'vectors/prefix.json': prefix.sha256,
    'vectors/proof-buffer.json': proof.sha256,
    'vectors/log-key-id-buffer.json': log.sha256,
    'vectors/response-buffer.json': response.sha256
  },
  entries,
  cases: entries.flatMap(entry => ['stable', 'grow', 'shrink'].map(change => ({
    id: `native-span-${entry.id}-${change}`,
    entry: entry.id,
    change,
    expected: change === 'shrink' ? entry.error : 'VALID',
    sourceOffset: 1,
    sourceBytesAfter: entry.sourceBytes + (change === 'grow' ? 1 : change === 'shrink' ? -1 : 0),
    output: change === 'shrink' ? 'NONE' : entry.output
  })))
};
writeFileSync(new URL('../vectors/native-span.json', import.meta.url), JSON.stringify(vectors, null, 2) + '\n');
console.log(`Wrote ${vectors.entries.length} inputs and ${vectors.cases.length} adjacent cases`);
