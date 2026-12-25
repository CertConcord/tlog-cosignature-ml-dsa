// Freeze calls at the last second of maxFutureSkew and maxAge and one second after it, for
// each function that takes them, with several limits and without a limit.
// All lines and signatures are those of the source vectors. Nothing is signed here.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { runCase, sourceVectors } from '../reference/time-limits-fixtures.mjs';

const linesOf = name => JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url))).lines;
const views = linesOf('witness-views'), published = linesOf('tlog-publish');
const subtrees = { ...linesOf('subtree-collect'), ...linesOf('subtree-previous-key') };

const vector = {
  schemaVersion: 1,
  scope: 'The time limits maxFutureSkew and maxAge in each function that takes them, at the limit and one second after it',
  source: { witness: 'c2spWitness', policy: 'c2spPolicy', checkpoint: 'c2spCheckpoint', cosignature: 'c2spCosignature' },
  sourceVectors, bases: {}, cases: [],
};
async function add(name, limit, at, limits) {
  const item = { id: `time-limits-${name}-${limit}`, base: name, at, ...limits };
  vector.cases.push({ ...item, ...await runCase(vector, item) });
}
const define = (name, lines, target, base) => {
  vector.bases[name] = { ...base, target };
  return Number(lines[target].timestamp);
};
// The target is the latest line of the call, so it alone decides at these times.
async function skew(name, lines, target, base) {
  const time = define(name, lines, target, base);
  for (const maxFutureSkew of [0, 29, 31, undefined])
    for (const [place, more] of [['at', 0], ['after', 1]])
      await add(name, `skew-${maxFutureSkew ?? 'default'}-${place}`, time - (maxFutureSkew ?? 30) - more, maxFutureSkew === undefined ? {} : { maxFutureSkew });
}
// The other lines are 3,601 seconds later than the target, so the calls need a large skew.
async function age(name, lines, target, base) {
  const time = define(name, lines, target, base), maxFutureSkew = 7200;
  for (const maxAge of [0, 86399, 86401])
    for (const [place, more] of [['at', 0], ['after', 1]]) await add(name, `age-${maxAge}-${place}`, time + maxAge + more, { maxFutureSkew, maxAge });
  await add(name, 'age-none-after-30-days', time + 30 * 86400, { maxFutureSkew });
}
const note = (checkpoint, ...lines) => ({ checkpoint, lines });

const w1 = { checkpoint: 'n13', start: '8', end: '13', key: 'w1-new', sign: 'w1-new-8-13', previous: 'w1', previousSign: 'w1-8-13' };
const w44 = { checkpoint: 'one', start: '0', end: '1', key: 'witness44-new', sign: 'witness44-new-0-1', previous: 'witness44', previousSign: 'witness44-0-1' };
for (const [name, line, keys] of [['mldsa87-current-key', 'n13-w1-new', w1], ['mldsa87-previous-key', 'n13-w1', w1],
  ['mldsa87-current-key-after-mldsa44', 'one-witness44-new', w44], ['mldsa44-previous-key', 'one-witness44', w44]])
  await skew(`sign-subtree-${name}`, subtrees, line, { function: 'processSignSubtree', ...keys, line });
await skew('post-sign-subtree-mldsa87', subtrees, 'n13-w1-future', { function: 'postSignSubtree', checkpoint: 'n13', start: '8', end: '13', line: 'n13-w1-future', key: 'w1', signature: 'w1-8-13' });
await skew('post-sign-subtree-mldsa44', subtrees, 'one-witness44', { function: 'postSignSubtree', checkpoint: 'one', start: '0', end: '1', line: 'one-witness44', key: 'witness44', signature: 'witness44-0-1' });
const collect = (log, line) => ({ function: 'collectSubtreeSignatures', note: note('n13', log, line, 'n13-w2', 'n13-w3'), start: '8', end: '13',
  policy: ['log <log>', 'witness w1 <w1> <url:a>', 'witness w2 <w2> <url:a>', 'witness w3 <w3> <url:a>', 'group g all w1 w2 w3', 'quorum g'],
  signatures: { [line]: 'w1-8-13', 'n13-w2': 'w2-8-13', 'n13-w3': 'w3-8-13' } });
await skew('collect-subtree-log-line', subtrees, 'n13-log-future', collect('n13-log-future', 'n13-w1'));
await skew('collect-subtree-witness-line', subtrees, 'n13-w1-future', collect('n13', 'n13-w1-future'));

const monitor = value => ({ function: 'getMonitorCheckpoint', note: value });
await skew('monitor-log-line', views, 'a5-future', monitor(note('a5', 'a5-future', 'a5-w1')));
await skew('monitor-witness-line', views, 'n5-w1-future', monitor(note('n5', 'n5', 'n5-w1-future')));
await age('monitor-old-witness-line', views, 'n5-w1-old', monitor(note('n5', 'n5', 'n5-w1-old')));

const policyOf = kind => ['log <log>', 'witness w1 <w1>', 'witness w2 <w2>', `group g ${kind} w1 w2`, 'quorum g'];
const [any, all] = ['any', 'all'].map(policyOf);
// One witness is enough here, so the result shows the reason for a line that does not count.
const apply = value => ({ function: 'verifyCheckpointPolicy', note: value, policy: any });
const future = note('a5', 'a5-future', 'a5-w1', 'a5-w2'), late = note('n5', 'n5', 'n5-w1-future', 'n5-w2'), old = note('n5', 'n5', 'n5-w1-old', 'n5-w2'), n3 = note('n3', 'n3', 'n3-w1', 'n3-w2');
await skew('policy-log-line', views, 'a5-future', apply(future));
await skew('policy-witness-line', views, 'n5-w1-future', apply(late));
await age('policy-old-witness-line', views, 'n5-w1-old', apply(old));
const compare = (stored, received) => ({ function: 'compareCheckpoints', stored, received, policy: all });
await skew('compare-received-log-line', views, 'a5-future', compare(n3, future));
await skew('compare-stored-log-line', views, 'a5-future', compare(future, n3));
await skew('compare-received-witness-line', views, 'n5-w1-future', compare(n3, late));
await skew('compare-stored-witness-line', views, 'n5-w1-future', compare(late, n3));
await age('compare-received-old-witness-line', views, 'n5-w1-old', compare(n3, old));
await age('compare-stored-old-witness-line', views, 'n5-w1-old', compare(old, n3));

await skew('post-add-checkpoint-response-line', views, 'n5-w1-future', { function: 'postAddCheckpoint', note: note('n5', 'n5'), reply: 'n5-w1-future' });
const gather = (value, reply, extra) => ({ function: 'collectWitnessLines', note: value, reply, policy: ['log <log>', 'witness w1 <w1> <url:a>', 'quorum w1'], ...extra });
await skew('collect-lines-log-line', views, 'a5-future', gather(note('a5', 'a5-future'), 'a5-w1'));
await skew('collect-lines-received-line', views, 'n5-w1-future', gather(note('n5', 'n5'), 'n5-w1-future'));
await skew('collect-lines-held-line', views, 'n5-w1-future', gather(note('n5', 'n5', 'n5-w1-future'), 'n5-w1', { keepLines: true }));

const three = (log, line) => note('three', log, line, 'w2-three');
const publish = (stored, value) => ({ function: 'publishCheckpoint', stored, note: value, policy: all });
await skew('publish-log-line', published, 'log-three-future', publish(null, three('log-three-future', 'w1-three')));
await skew('publish-later-line-of-one-key', published, 'w1-three-future', publish(three('log-three', 'w1-three'), three('log-three', 'w1-three-future')));
// The other line of this key is after the limit in all eight cases.
await skew('publish-earlier-line-of-one-key', published, 'w1-three-future', publish(three('log-three', 'w1-three-future'), three('log-three', 'w1-three-far-future')));

const look = (ask, view, policy, stored = note('n3', 'n3')) => ({ function: 'compareWitnessViews', stored, ask, view, policy });
await skew('views-log-line', views, 'a5-future', look('w2', note('a5', 'a5-future', 'a5-w2'), any));
await skew('views-line-of-the-witness', views, 'n5-w1-future', look('w1', note('n5', 'n5', 'n5-w1-future'), any));
await skew('views-line-of-another-witness', views, 'n5-w1-future', look('w2', note('n5', 'n5', 'n5-w2', 'n5-w1-future'), all));
await age('views-old-line-of-the-witness', views, 'n5-w1-old', look('w1', note('n5', 'n5', 'n5-w1-old'), any));
await age('views-old-line-of-another-witness', views, 'n5-w1-old', look('w2', note('n5', 'n5', 'n5-w2', 'n5-w1-old'), all));
await age('views-old-line-in-the-stored-checkpoint', views, 'n5-w1-old', look('w2', note('n3', 'n3', 'n3-w2'), all, old));

assert.equal(vector.cases.length, 257);
const text = JSON.stringify(vector, null, 2) + '\n';
writeFileSync(new URL('../vectors/time-limits.json', import.meta.url), text);
console.log('time-limits vectors', vector.cases.length, createHash('sha256').update(text).digest('hex'), text.length);
