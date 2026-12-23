// Freeze the least intersection of two quorums for tlog-policy files, and pairs of
// inconsistent checkpoints that both pass one policy. The witness keys of the policies are
// public octets without a private key. Only the checkpoint pairs have new signatures; they
// are ML-DSA-87 only, and their private keys are not kept.
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { mlDsa87C2spKeyID } from '../reference/c2sp-key-id.mjs';
import { sha, treeOf } from '../reference/checkpoint-follow-fixtures.mjs';
import { mlDsa87KeyID, subtreeInput } from '../reference/extension.mjs';
import { runFork, runPolicy } from '../reference/quorum-intersection-fixtures.mjs';

const at = 1700000100, origin = 'log.example/quorum';
const vector = {
  schemaVersion: 1,
  scope: 'The least number of witness keys and names that two quorums of one tlog-policy file share',
  source: { policy: 'c2spPolicy', witness: 'c2spWitness' },
  at, recordPrefixAscii: 'certconcord-quorum-intersection-', keyLabelAscii: 'certconcord-quorum-intersection-key-', checkpoints: {}, keys: {}, lines: {}, cases: [], forks: [],
};
const witnesses = ids => ids.map(id => `witness ${id.replace(':', '')} <${id.includes(':') ? id : `${id}:1`}>`);
const add = (id, lines, minKeys, minNames, [first, second, common] = []) => {
  const definition = { id: 'quorum-intersection-' + id, policy: lines }, outcome = runPolicy(vector, definition), context = `${id} ${JSON.stringify(outcome)}`;
  assert.deepEqual([outcome.minKeys, outcome.minNames, outcome.common.length], [minKeys, minNames, minKeys], context);
  if (first !== undefined) assert.deepEqual([outcome.first, outcome.second, outcome.common].map(list => list.join(' ')), [first, second, common], context);
  vector.cases.push({ ...definition, expected: `KEYS_${minKeys}_NAMES_${minNames}`, ...outcome });
};
const group = (ids, rule, ...rest) => [...witnesses(ids), `group g ${rule} ${ids.map(id => id.replace(':', '')).join(' ')}`, ...rest, 'quorum g'];

add('none', ['quorum none'], 0, 0, ['', '', '']);
add('none-with-witnesses', [...witnesses(['a', 'b']), 'quorum none'], 0, 0, ['', '', '']);
add('one-witness', [...witnesses(['a']), 'quorum a'], 1, 1, ['a', 'a', 'a']);
add('group-of-one', group(['a'], 'any'), 1, 1, ['a', 'a', 'a']);
add('any-of-two', group(['a', 'b'], 'any'), 0, 0, ['a', 'b', '']);
add('any-of-three', group(['a', 'b', 'c'], 'any'), 0, 0, ['a', 'b', '']);
add('all-of-two', group(['a', 'b'], 'all'), 2, 2);
add('all-of-three', group(['a', 'b', 'c'], 'all'), 3, 3, ['a b c', 'a b c', 'a b c']);
add('two-of-three', group(['a', 'b', 'c'], 2), 1, 1, ['a b', 'a c', 'a']);
add('two-of-four', group(['a', 'b', 'c', 'd'], 2), 0, 0, ['a b', 'c d', '']);
add('three-of-four', group(['a', 'b', 'c', 'd'], 3), 2, 2, ['a b c', 'a b d', 'a b']);
add('three-of-five', group(['a', 'b', 'c', 'd', 'e'], 3), 1, 1, ['a b c', 'a d e', 'a']);
add('four-of-five', group(['a', 'b', 'c', 'd', 'e'], 4), 3, 3);
add('two-of-five', group(['a', 'b', 'c', 'd', 'e'], 2), 0, 0, ['a b', 'c d', '']);
add('group-lists-members-in-other-order', [...witnesses(['a', 'b', 'c']), 'group g 2 c b a', 'quorum g'], 1, 1, ['b c', 'a c', 'c']);

// The two levels of groups of the specification text.
const levels = [...witnesses(['x1', 'x2', 'x3']), 'group x 2 x1 x2 x3', ...witnesses(['y1', 'y2', 'y3']), 'group y any y1 y2 y3', 'group x-and-y all x y', 'quorum x-and-y'];
add('two-levels-of-the-specification', levels, 1, 1, ['x1 x2 y1', 'x1 x3 y2', 'x1']);
add('two-levels-with-majorities', levels.map(line => line.replace('group y any', 'group y 2')), 2, 2);
add('any-of-two-groups', levels.map(line => line.replace('x-and-y all', 'x-and-y any')), 0, 0, ['x1 x2', 'y1', '']);
const three = (a, b, c) => [...witnesses(['a1', 'a2', 'a3', 'b1', 'b2', 'b3', 'c1', 'c2', 'c3']), `group a ${a} a1 a2 a3`, `group b ${b} b1 b2 b3`, `group c ${c} c1 c2 c3`];
add('two-of-three-groups', [...three(2, 2, 2), 'group g 2 a b c', 'quorum g'], 1, 1, ['a1 a2 b1 b2', 'a1 a3 c1 c2', 'a1']);
add('cheapest-group-is-last', [...three('all', 2, 'any'), 'group g 2 a b c', 'quorum g'], 0, 0, ['a1 a2 a3 c1', 'b1 b2 c2', '']);
add('all-of-three-groups', [...three('all', 2, 2), 'group g all a b c', 'quorum g'], 5, 5);
add('cheapest-group-is-in-the-middle', [...three('all', 2, 'all'), 'group g 2 a b c', 'quorum g'], 1, 1, ['a1 a2 a3 b1 b2', 'b1 b3 c1 c2 c3', 'b1']);
add('groups-of-one-around-a-group', [...witnesses(['a', 'b', 'c']), 'group g1 2 a b c', 'group g2 any g1', 'group g3 all g2', 'quorum g3'], 1, 1);
add('group-and-witness', [...witnesses(['a', 'b', 'c', 'd']), 'group g1 any a b', 'group g 2 g1 c d', 'quorum g'], 0, 0, ['a c', 'b d', '']);

// Witnesses and groups that the quorum does not reach.
add('quorum-is-one-of-several-witnesses', [...witnesses(['a', 'b', 'c']), 'group g any a c', 'quorum b'], 1, 1, ['b', 'b', 'b']);
add('unused-group', [...witnesses(['a', 'b', 'c', 'd']), 'group g 2 a b c', 'group unused any d', 'quorum g'], 1, 1);

// Several keys of one name.
add('two-keys-of-one-witness', group(['a:1', 'a:2'], 'any'), 0, 1, ['a1', 'a2', '']);
add('two-keys-of-one-witness-in-a-majority', [...witnesses(['a:1', 'a:2', 'b', 'c']), 'group a any a1 a2', 'group g 2 a b c', 'quorum g'], 0, 1, ['a1 b', 'a2 c', '']);
add('two-keys-of-each-witness', [...witnesses(['a:1', 'a:2', 'b:1', 'b:2', 'c:1', 'c:2']), 'group a any a1 a2', 'group b any b1 b2', 'group c any c1 c2', 'group g all a b c', 'quorum g'], 0, 3);
add('all-keys-of-one-witness', group(['a:1', 'a:2'], 'all'), 2, 1);
add('two-keys-of-one-witness-must-both-sign', [...witnesses(['a:1', 'a:2', 'b']), 'group a all a1 a2', 'group g all a b', 'quorum g'], 3, 2);
// The member with three keys of one name costs the most keys and the fewest names.
add('fewest-names-need-another-pair', [...witnesses(['a', 'b', 'c', 'd', 'e:1', 'e:2', 'e:3']), 'group g1 all a b', 'group g2 all c d', 'group g3 all e1 e2 e3', 'group g 2 g1 g2 g3', 'quorum g'], 2, 1,
  ['a b c d', 'a b e1 e2 e3', 'a b']);
add('nested-groups-of-one-name', [...witnesses(['a:1', 'a:2', 'a:3', 'b', 'c']), 'group a-old any a1 a2', 'group a all a-old a3', 'group g 2 a b c', 'quorum g'], 1, 1);
add('two-keys-of-one-name-as-members', group(['a:1', 'a:2', 'b'], 2), 1, null);
add('one-name-in-two-groups', [...witnesses(['a:1', 'b', 'a:2', 'c']), 'group g1 any a1 b', 'group g2 any a2 c', 'group g all g1 g2', 'quorum g'], 0, null, ['a1 a2', 'b c', '']);
add('one-name-in-a-group-and-beside-it', [...witnesses(['a:1', 'a:2', 'a:3', 'b']), 'group a any a1 a2', 'group g 2 a a3 b', 'quorum g'], 0, null, ['a1 a3', 'a2 b', '']);
add('second-key-is-outside-the-quorum', [...witnesses(['a:1', 'b', 'c', 'a:2']), 'group g 2 a1 b c', 'quorum g'], 1, 1);
add('second-key-is-in-an-unused-group', [...witnesses(['a:1', 'b', 'c', 'a:2', 'd']), 'group g 2 a1 b c', 'group unused all a2 d', 'quorum g'], 1, 1);
add('spread-name-is-outside-the-quorum', [...witnesses(['a', 'b', 'c', 'd:1', 'd:2', 'e']), 'group g 2 a b c', 'group unused 2 d1 d2 e', 'quorum g'], 1, 1);

// Limits of the policy reader: 64 witnesses and 64 groups.
const many = Array.from({ length: 64 }, (_, i) => `w${i}`);
add('64-witnesses-33', group(many, 33), 2, 2);
add('64-witnesses-32', group(many, 32), 0, 0);
add('64-witnesses-in-groups', [...witnesses(many), ...Array.from({ length: 16 }, (_, i) => `group g${i} 3 ${many.slice(4 * i, 4 * i + 4).join(' ')}`), `group g 11 ${Array.from({ length: 16 }, (_, i) => `g${i}`).join(' ')}`, 'quorum g'], 12, 12);
add('64-nested-groups', [...witnesses(many), 'group g0 any w0', ...Array.from({ length: 63 }, (_, i) => `group g${i + 1} all g${i} w${i + 1}`), 'quorum g63'], 64, 64);

// Two trees of one log. The signatures are new.
const pairs = {}, line = (key, checkpoint) => {
  const { name, role } = vector.keys[key], target = vector.checkpoints[checkpoint], stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(at));
  const signature = sign(null, subtreeInput({ name, origin, start: 0n, end: BigInt(target.size), root: Buffer.from(target.rootHex, 'hex'), timestamp: BigInt(at) }),
    { key: pairs[key].privateKey, context: Buffer.alloc(0) });
  const keyID = (role === 'log' ? mlDsa87C2spKeyID : mlDsa87KeyID)(name, pairs[key].publicKey);
  vector.lines[`${checkpoint}-${key}`] = { key, checkpoint, timestamp: String(at), text: `\u2014 ${name} ${Buffer.concat([keyID, stamp, signature]).toString('base64')}\n` };
};
for (const [id, role, name] of [['log', 'log', origin], ['s1', 'witness', 'witness.example/s1'], ['s1-new', 'witness', 'witness.example/s1'], ['s2', 'witness', 'witness.example/s2'], ['s3', 'witness', 'witness.example/s3']]) {
  pairs[id] = generateKeyPairSync('ml-dsa-87');
  vector.keys[id] = { role, name, algorithm: 'ml-dsa-87', spkiHex: pairs[id].publicKey.export({ format: 'der', type: 'spki' }).toString('hex') };
}
for (const [id, tree] of [['n5', { kind: 'records', size: '5' }], ['n7', { kind: 'records', size: '7', changed: { 2: 'certconcord-quorum-intersection-other-2' } }]]) {
  vector.checkpoints[id] = { origin, size: tree.size, tree };
  vector.checkpoints[id].rootHex = treeOf(vector, id).root.toString('hex');
}
for (const id of ['log', 's1', 's2']) line(id, 'n5');
for (const id of ['log', 's1', 's1-new', 's2', 's3']) line(id, 'n7');
const signers = ['log <log>', 'witness s1 <s1>', 'witness s1-new <s1-new>', 'witness s2 <s2>', 'witness s3 <s3>'], notMet = 'TLOG_POLICY_QUORUM_NOT_MET';
const fork = async (id, rules, [first, second], minKeys, results) => {
  const definition = { id: 'quorum-intersection-fork-' + id, policy: [...signers, ...rules], notes: [['n5', first], ['n7', second]].map(([checkpoint, keys]) =>
    ({ checkpoint, lines: ['log', ...keys].map(key => `${checkpoint}-${key}`) })) };
  const outcome = await runFork(vector, definition);
  assert.deepEqual(outcome, { minKeys, results, comparison: 'INCONSISTENT' }, id);
  vector.forks.push({ ...definition, expected: results.join('_AND_'), ...outcome });
};
await fork('passes-any-of-two', ['group g any s1 s2', 'quorum g'], [['s1'], ['s2']], 0, ['MET', 'MET']);
await fork('passes-a-majority-while-a-witness-changes-its-key', ['group r any s1 s1-new', 'group g 2 r s2 s3', 'quorum g'], [['s1', 's2'], ['s1-new', 's3']], 0, ['MET', 'MET']);
await fork('passes-a-majority-if-one-witness-signs-both', ['group g 2 s1 s2 s3', 'quorum g'], [['s1', 's2'], ['s1', 's3']], 1, ['MET', 'MET']);
await fork('fails-a-majority-without-a-common-witness', ['group g 2 s1 s2 s3', 'quorum g'], [['s1', 's2'], ['s3']], 1, ['MET', notMet]);

const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/quorum-intersection.json', import.meta.url), text);
console.log('quorum intersection vectors', vector.cases.length, vector.forks.length, sha(text));
