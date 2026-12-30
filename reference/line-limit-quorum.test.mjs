import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { checkCountingDefault } from './superseded-fixtures.mjs';
import { verifierKey } from './key-rotation-fixtures.mjs';
import { runCase } from './line-limit-quorum-fixtures.mjs';
import { signedNoteKeyID } from './c2sp-key-id.mjs';
import { cheapestQuorum, parseTlogPolicy, quorumMet } from './tlog-policy.mjs';
import { publishCheckpoint } from './tlog-publish.mjs';
import { expectedOf } from './tlog-publish-fixtures.mjs';
import { sha } from './witness-collect-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url));
const vector = JSON.parse(read('vectors/line-limit-quorum.json'));
const fields = ['expected', 'requests', 'tileReads', 'clockReads', 'noteSha256', 'counted', 'witnesses', 'answers', 'writes', 'final'];

assert.equal(vector.cases.length, 47);
for (const item of vector.cases) test(item.id, { timeout: 60000 }, async () => {
  const replay = () => runCase(vector, item).then(outcome => ({ expected: outcome.answers && expectedOf(outcome), ...outcome }));
  const expected = Object.fromEntries(fields.filter(field => field in item).map(field => [field, item[field]]));
  assert.deepEqual(await replay(), expected);
  await checkCountingDefault(item.id, expected, replay);
});

test('the source vectors of the cases with too many lines are unchanged', () => {
  for (const [path, digest] of Object.entries(vector.sourceVectors)) assert.equal(sha(read(path)), digest, path);
});

// 21 of the 22 listed Ed25519 keys do not have the name of the log, and their lines fill the note.
test('a joined note without space for the log line that counts is not used', async () => {
  const { origin, size, rootHex } = vector.checkpoints.many, last = 21, type = Buffer.from([1]);
  const names = [...Array.from({ length: last }, (_, i) => `log.example/${i}-`.padEnd(255, 'x')), origin], pairs = names.map(() => generateKeyPairSync('ed25519'));
  const raw = pairs.map(({ publicKey }) => publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)), ids = names.map((name, i) => signedNoteKeyID(name, type, raw[i]));
  const lineOf = (i, signature) => `\u2014 ${names[i]} ${Buffer.concat([ids[i], signature]).toString('base64')}\n`;
  const head = `${origin}\n${size}\n${Buffer.from(rootHex, 'hex').toString('base64')}\n`, body = `${head}${'x'.repeat(1048576 - head.length - 2 - last * Buffer.byteLength(lineOf(0, Buffer.alloc(64))))}\n`;
  const noteOf = (logs, ...witnesses) => `${body}\n${logs.map(i => lineOf(i, sign(null, Buffer.from(body), pairs[i].privateKey))).join('')}${witnesses.map(id => vector.lines[id].text).join('')}`;
  const others = Array.from({ length: last - 1 }, (_, i) => i), first = noteOf([...others, last]);
  for (const [quorum, witnesses, published, quorumIsMet] of [['none', [], false, true], ['w', [], false, false], ['w', ['w1-many'], true, true], ['w', ['w1-many-near'], true, false]]) {
    const policy = parseTlogPolicy(Buffer.from(names.map((name, i) => `log ${name}+${ids[i].toString('hex')}+${Buffer.concat([type, raw[i]]).toString('base64')}\n`).join('') +
      `witness w ${verifierKey(vector.keys.w1)}\nquorum ${quorum}\n`));
    const given = noteOf([last - 1, last], ...witnesses);
    let stored = first;
    const store = { read: async () => stored, replace: async (_, next) => { stored = next; return true; } };
    const result = await publishCheckpoint(given, policy, { clock: () => vector.at, largerTreeNotCompared: true }, store);
    assert.deepEqual([result, stored], [{ checkpoint: published ? given : first, published, quorumMet: quorumIsMet, comparedWithStored: false }, published ? given : first]);
  }
});

test('the cheapest quorum has the smallest cost of all sets of witnesses', () => {
  let seed = 7, none = 0;
  const random = limit => { seed = (seed * 48271) % 2147483647; return seed % limit; };
  for (let run = 0; run < 3000; run++) {
    const names = Array.from({ length: 1 + random(7) }, (_, i) => `w${i}`), free = [...names], groups = [];
    while (free.length > 1 && random(5)) {
      const members = Array.from({ length: 1 + random(Math.min(4, free.length)) }, () => free.splice(random(free.length), 1)[0]);
      groups.push({ name: `g${groups.length}`, threshold: 1 + random(members.length), members });
      free.push(`g${groups.length - 1}`);
    }
    const policy = { groups, quorum: free[random(free.length)], countMlDsa44: true };
    const costs = new Map(names.filter(() => random(6)).map(name => [name, [random(3), random(4)]]));
    const costOf = set => [0, 1].map(i => set.reduce((sum, name) => sum + costs.get(name)[i], 0));
    let least = null;
    for (let bits = 0; bits < 1 << costs.size; bits++) {
      const set = [...costs.keys()].filter((_, i) => bits >> i & 1);
      if (!quorumMet(policy, set)) continue;
      const cost = costOf(set);
      if (least === null || cost[0] < least[0] || (cost[0] === least[0] && cost[1] < least[1])) least = cost;
    }
    const found = cheapestQuorum(policy, costs);
    if (least === null) none++;
    assert.deepEqual(found && costOf(found), least, JSON.stringify([policy, [...costs]]));
    assert(found === null || quorumMet(policy, found) && new Set(found).size === found.length);
  }
  assert(none > 100 && none < 2000, String(none));
  assert.deepEqual(cheapestQuorum({ groups: [], quorum: 'none' }, new Map()), []);
});
