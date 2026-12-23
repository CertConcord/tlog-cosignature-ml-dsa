// Rebuilds the notes of vectors/role-identifiers.json and passes them to each entry
// point. Used by the vector builder and the Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { processAddCheckpoint } from './add-checkpoint.mjs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { mlDsa87C2spKeyID, mlDsa87C2spVerifierKey, mlDsa87WitnessVerifierKey } from './c2sp-key-id.mjs';
import { postSignSubtree } from './client.mjs';
import { mlDsa87KeyID, selectMlDsa87Key } from './extension.mjs';
import { processSignSubtree, processSignSubtreeBytes } from './http.mjs';
import { getMonitorCheckpoint } from './monitor-client.mjs';
import { parseTlogPolicy, verifyCheckpointPolicy } from './tlog-policy.mjs';
import { formatTlogProof, parseTlogProof, verifyTlogProof } from './tlog-proof.mjs';
import { assertCheckpointLogSignature, verifySubtreeCheckpoint, verifySubtreeRequest, verifySubtreeResponse } from './transport.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const publicKey = party => createPublicKey({ key: Buffer.from(party.spkiHex, 'hex'), format: 'der', type: 'spki' });
export const identifiers = { 'key-id': mlDsa87C2spKeyID, hint: mlDsa87KeyID };

const body = (vector, origin) => `${origin}\n${vector.size}\n${Buffer.from(vector.rootHex, 'hex').toString('base64')}\n`;
// A line is written as "signature/identifier". Only the identifier differs
// between the lines "s/key-id" and "s/hint".
function signatureLine(vector, line) {
  const [id, kind] = line.split('/');
  const { signer, timestamp, base64 } = vector.signatures[id];
  const { name } = vector.parties[signer];
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(timestamp));
  const key = publicKey(vector.parties[signer]);
  return `\u2014 ${name} ${Buffer.concat([identifiers[kind](name, key), stamp, Buffer.from(base64, 'base64')]).toString('base64')}\n`;
}
export function buildNote(vector, { log, lines }) {
  return `${body(vector, vector.parties[log].name)}\n${lines.map(line => signatureLine(vector, line)).join('')}`;
}

async function served(reply, run) {
  let requests = 0;
  const server = createServer((request, response) => { requests++; request.resume(); request.on('end', () => response.end(reply)); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try { return { value: await run(`http://127.0.0.1:${server.address().port}/`), calls: () => requests }; }
  catch (error) { return { error, calls: () => requests }; }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}
const attempt = run => { try { return { value: run() }; } catch (error) { return { error }; } };

// Returns the outcome, the number of signer calls or HTTP requests where the entry
// has any, and what an accepting entry reports about the counted lines.
export async function runCase(vector, item) {
  const { at } = vector;
  const party = id => ({ name: vector.parties[id].name, publicKey: publicKey(vector.parties[id]) });
  const signature = id => Buffer.from(vector.signatures[id].base64, 'base64');
  const { name: origin } = vector.parties[item.log ?? 'l'];
  const note = item.lines ? buildNote(vector, item) : null;
  const logKeys = (item.admittedLogs ?? []).map(party);
  const witness = item.admittedWitness ? { ...party(item.admittedWitness), at } : null;
  const request = `subtree 0 1\n${Buffer.from(vector.rootHex, 'hex').toString('base64')}\n\n${note}`;
  const policy = () => parseTlogPolicy(Buffer.from([
    ...logKeys.map(key => `log ${mlDsa87C2spVerifierKey(key.name, key.publicKey)}\n`),
    witness ? `witness W ${mlDsa87WitnessVerifierKey(witness.name, witness.publicKey)}\nquorum W\n` : 'quorum none\n'].join('')));
  const counted = value => ({ logs: value.logs.map(entry => entry.keyName), witnesses: value.witnesses.map(entry => entry.keyName) });
  let signed = 0;
  const signer = id => () => { signed++; return signature(id); };
  const service = { ...witness, originKnown: value => value === origin, sign: signer('k-subtree') };

  const entries = {
    processAddCheckpoint: () => attempt(() => processAddCheckpoint(`old 0\n\n${note}`, { ...witness,
      logKeys: value => value === origin ? logKeys : null, latest: () => ({ size: 0n, timestamp: 0n }), sign: signer(item.reply) })),
    getMonitorCheckpoint: () => served(note, url => getMonitorCheckpoint(url, origin, witness, logKeys)),
    verifyCheckpointPolicy: () => attempt(() => verifyCheckpointPolicy(note, policy(), { at })),
    verifyTlogProof: () => attempt(() => verifyTlogProof(parseTlogProof(formatTlogProof({ index: 0n, proof: [], checkpoint: note })),
      Buffer.from(vector.rootHex, 'hex'), policy(), { at })),
    assertCheckpointLogSignature: () => attempt(() => assertCheckpointLogSignature(note,
      { name: logKeys[0].name, keyID: mlDsa87C2spKeyID(logKeys[0].name, logKeys[0].publicKey) })),
    verifySubtreeCheckpoint: () => attempt(() => verifySubtreeCheckpoint(note, witness)),
    verifySubtreeRequest: () => attempt(() => verifySubtreeRequest(request, witness)),
    verifySubtreeResponse: () => attempt(() => verifySubtreeResponse(request, signature('k-subtree').toString('base64') + '\n', witness)),
    postSignSubtree: () => served(signature('k-subtree').toString('base64') + '\n', url => postSignSubtree(url, request, witness)),
    processSignSubtree: () => attempt(() => processSignSubtree(request, service)),
    processSignSubtreeBytes: () => attempt(() => processSignSubtreeBytes(Buffer.from(request, 'utf8'), service)),
    postAddCheckpoint: () => served(item.lines.map(line => signatureLine(vector, line)).join(''),
      url => postAddCheckpoint(url, `old 0\n\n${body(vector, origin)}\n${signatureLine(vector, 'l-log/key-id')}`, witness)),
    selectMlDsa87Key: () => attempt(() => selectMlDsa87Key(witness.name, identifiers[item.identifier](witness.name, witness.publicKey),
      [{ name: witness.name, publicKey: witness.publicKey }])),
  };
  const { value, error, calls } = await entries[item.entry]();
  if (error && typeof error.code !== 'string') throw error;
  const isService = item.entry.startsWith('process');
  const outcome = { expected: error ? error.code : isService ? `HTTP_${value.status}` : 'VALID' };
  if (note !== null) outcome.noteSha256 = sha(note);
  if (isService) outcome.signerCalls = signed;
  if (calls) outcome.requests = calls();
  if (item.entry === 'processAddCheckpoint' && value?.status === 200) outcome.monitorNoteSha256 = sha(value.record.monitorNote);
  if (value?.logs) outcome.counted = counted(value);
  return outcome;
}
