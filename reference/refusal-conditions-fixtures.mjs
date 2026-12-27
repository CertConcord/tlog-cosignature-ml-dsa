// Runs the cases of vectors/refusal-conditions.json. A case has one call and its input.
// Used by the vector builder and the Node test only.
import { createHash, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { postAddCheckpoint } from './add-checkpoint-client.mjs';
import { postSignSubtree } from './client.mjs';
import { verifyConsistency } from './consistency.mjs';
import { parseVerifierKey } from './tlog-policy.mjs';
import { parseTlogProof } from './tlog-proof.mjs';
import { parseSubtreeRequest } from './transport.mjs';

const hex = text => Buffer.from(text, 'hex');
// The signed requests and replies come from these merged vectors.
const paths = ['vectors/add-checkpoint.json', 'vectors/subtree-http.json'];
const files = paths.map(path => readFileSync(new URL('../' + path, import.meta.url)));
export const sourceVectors = Object.fromEntries(paths.map((path, index) => [path, createHash('sha256').update(files[index]).digest('hex')]));
const [add, subtree] = files.map(bytes => JSON.parse(bytes));
const witnessOf = ({ witness: { name, spkiHex, at } }) => ({ name, publicKey: createPublicKey({ key: hex(spkiHex), format: 'der', type: 'spki' }), at });
const first = add.cases.find(({ id }) => id === 'add-first-cosign-0-to-7');
const exchanges = {
  postAddCheckpoint: { post: postAddCheckpoint, request: hex(first.wireUtf8Hex), reply: hex(first.responseUtf8Hex), witness: witnessOf(add) },
  postSignSubtree: { post: postSignSubtree, request: hex(subtree.requests.valid.utf8Hex), reply: hex(subtree.bodies.success.utf8Hex), witness: witnessOf(subtree) },
};

// Sends the merged request to a server that gives the merged reply with the edit of the case.
async function exchange({ call, before = '', after = '', highBitAt }) {
  const { post, request, reply, witness } = exchanges[call];
  const body = Buffer.concat([Buffer.from(before), reply, Buffer.from(after)]);
  if (highBitAt !== undefined) body[highBitAt] |= 0x80;
  const server = createServer((incoming, response) => { incoming.resume(); response.writeHead(200).end(body); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await post(`http://127.0.0.1:${server.address().port}/`, request.toString('utf8'), witness);
    return 'VERIFIED';
  } finally {
    server.close();
    server.closeAllConnections();
  }
}

const calls = {
  postAddCheckpoint: exchange,
  postSignSubtree: exchange,
  parseTlogProof: ({ text }) => { parseTlogProof(Buffer.from(text)); return 'PARSED'; },
  parseSubtreeRequest: ({ text }) => { parseSubtreeRequest(text); return 'PARSED'; },
  parseVerifierKey: ({ text, role }) => { parseVerifierKey(text, role); return 'PARSED'; },
  verifyConsistency: ({ oldSize, newSize, oldRootHex, newRootHex }) =>
    verifyConsistency(BigInt(oldSize), BigInt(newSize), hex(oldRootHex), hex(newRootHex), []) ? 'ACCEPTED' : 'REFUSED',
};

export async function runCase(input) {
  try { return await calls[input.call](input); } catch (error) {
    if (typeof error?.code !== 'string') throw error;
    return error.code;
  }
}
