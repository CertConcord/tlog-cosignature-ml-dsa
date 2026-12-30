// superseded.json lists the cases of earlier vectors whose expectation a later change replaced.
// The vector files keep their bytes. The test of a corpus reads `now` for a listed case. A member
// that `now` leaves out has no expectation any more, and that test checks that it has no value.
// With the recorded inputs, an option group says that each case requires the given option to
// reach its recorded expectation, or its `now` expectation if it has a replacement.
// parseTlogPolicy takes countMlDsa44 as a parser option. Added result members are not listed.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import { outcomeFields as followOutcomeFields } from './checkpoint-follow-fixtures.mjs';
import { outcomeFields as publishOutcomeFields } from './tlog-publish-consistency-fixtures.mjs';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const order = (a, b) => compare(a.file, b.file) || compare(a.array, b.array) || compare(a.id, b.id);
// The value at a JSON Pointer (RFC 6901).
const at = (value, pointer) => pointer.split('/').slice(1).reduce((found, part) => {
  const name = part.replaceAll('~1', '/').replaceAll('~0', '~');
  assert(found !== null && typeof found === 'object' && Object.hasOwn(found, name), 'the pointer names a value');
  return found[name];
}, value);

const countingInputs = {
  'key-rotation': () => true,
  'line-limit-quorum': () => true,
  'names-and-comparisons': () => true,
  'subtree-collect': () => true,
  'subtree-previous-key': (_, array) => array === '/collectCases',
  'tlog-policy': item => item.kind === 'checkpoint',
  'tlog-proof': item => item.kind === 'verify',
  'tlog-publish': () => true,
  'witness-collect': () => true,
  'witness-collect-keep-lines': () => true,
};
const publishes = item => item.input.call === 'publishCheckpoint';
const timedPublication = (item, _, vector) => vector.bases[item.base].function === 'publishCheckpoint';
const publicationInputs = {
  'ed25519-small-order': item => item.entry?.startsWith('publishCheckpoint') || item.repair && (item.repair !== 'append' || item.publish),
  'fork-proof-limit': publishes,
  'line-limit-quorum': item => item.function === 'publishCheckpoint',
  'names-and-comparisons': publishes,
  'refusal-parts': publishes,
  'time-limits': timedPublication,
  'time-limits-each-line': timedPublication,
  'tlog-commit-publish-cause': item => item.publish.checkpoint?.withoutTiles,
  'tlog-publish': () => true,
  'tlog-publish-consistency': item => item.withoutTiles,
};

function checkIndex({ format, entries, options, ...rest }, vectorOf, changes, exists, outcomeMembersOf) {
  assert.equal(format, 'superseded-index-2');
  assert.deepEqual(rest, {});
  const vectorCases = ({ file, array }) => {
    assert.match(array, /^\//);
    const cases = at(vectorOf(file), array);
    assert(Array.isArray(cases), 'the pointer names an array');
    return cases;
  };
  const checkHeading = since => assert.equal(changes.split('\n').filter(line => line === `## ${since}`).length, 1, 'the heading occurs once');
  for (const [index, entry] of entries.entries()) {
    assert.deepEqual(Object.keys(entry), ['file', 'array', 'id', 'earlier', 'now', 'since', 'heldBy']);
    const { file, array, id, earlier, now, since, heldBy } = entry;
    assert(index === 0 || order(entries[index - 1], entry) < 0, 'in order, and none twice');
    const found = vectorCases({ file, array }).filter(item => item.id === id);
    assert.equal(found.length, 1, 'the case occurs once in this array');
    assert(Object.keys(earlier).length > 0 && Object.keys(now).length > 0);
    const allowed = outcomeMembersOf(file, array);
    for (const member of [...Object.keys(earlier), ...Object.keys(now)]) {
      assert(allowed.includes(member), `${member}: not an outcome member of ${file}${array}`);
    }
    for (const [member, value] of Object.entries(earlier)) {
      assert.deepEqual(found[0][member], value);
      if (Object.hasOwn(now, member)) assert.notDeepEqual(now[member], value);
    }
    for (const member of Object.keys(now)) assert(Object.hasOwn(earlier, member) || !Object.hasOwn(found[0], member), 'the case has no such member');
    checkHeading(since);
    assert(heldBy === null || exists(heldBy));
  }
  const seen = new Set();
  let previous;
  for (const group of options) {
    assert.deepEqual(Object.keys(group), ['file', 'array', 'ids', 'option', 'since']);
    const { file, array, ids, option, since } = group;
    assert(option && typeof option === 'object' && !Array.isArray(option));
    const [name, ...extra] = Object.keys(option);
    assert(extra.length === 0 && ['countMlDsa44', 'largerTreeNotCompared'].includes(name) && option[name] === true);
    const position = { file, array, id: name };
    assert(!previous || order(previous, position) < 0, 'option groups are sorted');
    previous = position;
    assert(Array.isArray(ids) && ids.length > 0);
    const cases = vectorCases(group);
    for (const [index, id] of ids.entries()) {
      assert(typeof id === 'string' && (index === 0 || compare(ids[index - 1], id) < 0));
      assert.equal(cases.filter(item => item.id === id).length, 1, id);
      const key = `${name}:${id}`;
      assert(!seen.has(key), key);
      seen.add(key);
    }
    checkHeading(since);
  }
}

test('the index of superseded expectations is correct', () => {
  const text = read('superseded.json'), index = JSON.parse(text);
  assert.equal(text, JSON.stringify(index, null, 2) + '\n');
  const vectors = new Map();
  const outcomeMembers = new Map([
    ['vectors/checkpoint-follow.json', followOutcomeFields],
    ['vectors/tlog-publish-consistency.json', publishOutcomeFields],
  ]);
  checkIndex(index, file => {
    assert.match(file, /^vectors\/[a-z0-9-]+\.json$/);
    if (!vectors.has(file)) vectors.set(file, JSON.parse(read(file)));
    return vectors.get(file);
  }, read('CHANGES.md'), path => existsSync(new URL(`../${path}`, import.meta.url)), (file, array) => {
    assert.equal(array, '/cases');
    const members = outcomeMembers.get(file);
    assert(members, `no outcome members for ${file}${array}`);
    return members;
  });
  for (const { file, heldBy } of index.entries) {
    assert.equal(heldBy, file.replace(/^vectors\//, 'reference/').replace(/\.json$/, '.test.mjs'));
  }
  for (const { file, array, ids, option } of index.options) {
    const vector = vectors.get(file), corpus = file.slice('vectors/'.length, -'.json'.length);
    const inputs = option.countMlDsa44 ? countingInputs : publicationInputs;
    const checked = inputs[corpus];
    assert(typeof checked === 'function', `no option replay for ${file}`);
    const cases = at(vector, array);
    for (const id of ids) assert(checked(cases.find(item => item.id === id), array, vector), `${id}: not an input of the option replay`);
  }
});

test('each fault of an entry is found', () => {
  const entry = { file: 'a', array: '/cases', id: 'one', earlier: { expected: 'X', size: 1 }, now: { expected: 'Y', size: 2 }, since: 'New', heldBy: null };
  const vector = { cases: [{ id: 'one', expected: 'X', size: 1, other: 1 }, { id: 'two', expected: 'X' }, { id: 'two', expected: 'X' }],
    'part/~': { cases: [{ id: 'one', expected: 'X', size: 1 }] }, more: [{ id: 'three', expected: 'X' }, { id: 'zero', expected: 'X' }], object: { length: 1 } };
  const check = (entries, changes = '# Changes\n\n## New\n', options = []) =>
    checkIndex({ format: 'superseded-index-2', entries, options }, () => vector, changes, () => false,
      () => ['expected', 'size', 'fault']);
  const nested = { ...entry, array: '/part~1~0/cases' }, third = { ...entry, array: '/more', id: 'three', earlier: { expected: 'X' }, now: { expected: 'Y' } };
  check([]);
  check([entry, third, { ...third, id: 'zero' }, nested, { ...entry, file: 'b' }]);
  // A member without an expectation now, a new member, and null as a value.
  for (const now of [{ expected: 'Y' }, { size: 2 }, { fault: 'Z' }, { expected: 'Y', size: 2, fault: 'Z' }, { expected: null }]) check([{ ...entry, now }]);
  for (const change of [{ id: 'none' }, { id: 'two', earlier: { expected: 'X' }, now: { expected: 'Y' } }, { array: '/more' }, { array: '/none' }, { array: '' }, { array: 'x/cases' },
    { array: '/object' }, { earlier: { expected: 'Z', size: 1 } }, { now: { expected: 'X' } }, { now: { expected: 'Y', size: 1 } }, { now: { expected: 'Y', other: 2 } }, { now: { expected: 'Y', other: 1 } },
    { earlier: {} }, { earlier: {}, now: { fault: 'Z' } }, { now: {} }, { earlier: { missing: 1 }, now: { missing: 2 } }, { since: 'Old' }, { heldBy: 'nowhere' }, { extra: 1 }]) {
    assert.throws(() => check([{ ...entry, ...change }]), assert.AssertionError, JSON.stringify(change));
  }
  const { array, ...without } = entry;
  assert.throws(() => check([without]), assert.AssertionError);
  for (const entries of [[entry, entry], [nested, entry], [{ ...third, id: 'zero' }, third], [{ ...entry, file: 'b' }, entry]]) assert.throws(() => check(entries), assert.AssertionError);
  assert.throws(() => check([entry], '## New\n## New\n'), assert.AssertionError);
  assert.throws(() => check([{ ...entry, earlier: { ...entry.earlier, other: 1 } }]), /other: not an outcome member/);
  assert.throws(() => check([{ ...entry, now: { ...entry.now, policy: [] } }]), /policy: not an outcome member/);
  const group = { file: 'a', array: '/cases', ids: ['one'], option: { countMlDsa44: true }, since: 'New' };
  check([entry], undefined, [group]);
  for (const change of [{ ids: ['none'] }, { ids: [] }, { ids: ['one', 'one'] }, { ids: ['two'] },
    { ids: ['one', 'none'] }, { option: { countMlDsa44: false } }, { option: {} }, { since: 'Old' }]) {
    assert.throws(() => check([], undefined, [{ ...group, ...change }]), assert.AssertionError);
  }
  assert.throws(() => check([], undefined, [group, group]), assert.AssertionError);
  assert.throws(() => check([], undefined, [{ ...group, array: '/more', ids: ['zero', 'three'] }]), assert.AssertionError);
});

// Pin quoted full case IDs by file. Comments may count. This cannot find a replacement
// chosen by a property, an ID built from parts, a changed use of a place that already names
// the ID, or a replacement in a file of another name, such as a shared Python module.
const namedPlaces = {
  'reference/add-checkpoint-client.test.mjs': '13 451b259b',
  'reference/add-checkpoint.test.mjs': '6 7829e2ca',
  'reference/add-raw-utf8.test.mjs': '6 d27a92c4',
  'reference/add-state-root-cas.test.mjs': '3 1c8f8203',
  'reference/add-state-root.test.mjs': '4 18936a36',
  'reference/add-state-snapshot.test.mjs': '3 d728f4ce',
  'reference/c2sp-key-id.test.mjs': '3 425b7e6c',
  'reference/checkpoint-follow-fixtures.mjs': '2 fcc3c122',
  'reference/checkpoint-signature-count.test.mjs': '6 ff997e62',
  'reference/checkpoint-timestamp-zero.test.mjs': '1 c543ece8',
  'reference/client.test.mjs': '1 c543ece8',
  'reference/consistency-zero-root.test.mjs': '6 267315d5',
  'reference/consistency.test.mjs': '1 c543ece8',
  'reference/cross-runtime-checkpoint.test.mjs': '5 335aac2c',
  'reference/cross-runtime.test.mjs': '4 1fc25aa9',
  'reference/http-interop.test.mjs': '2 fcc3c122',
  'reference/http-key-snapshot.test.mjs': '1 c543ece8',
  'reference/http-live-sign.test.mjs': '5 75e169d8',
  'reference/http.test.mjs': '1 c543ece8',
  'reference/mixed-parameter-set.test.mjs': '1 c543ece8',
  'reference/mldsa87-log-key.test.mjs': '4 453e906d',
  'reference/names-and-comparisons.test.mjs': '1 d56b241b',
  'reference/native-span.test.mjs': '12 eb23401a',
  'reference/proof-boundaries.test.mjs': '1 c543ece8',
  'reference/quorum-algorithm-fixtures.mjs': '6 a1c7d5ae',
  'reference/raw-subtree-adapter.test.mjs': '8 d28b5fe7',
  'reference/raw-utf8-request.test.mjs': '5 52033357',
  'reference/refusal-conditions-fixtures.mjs': '1 e19821e5',
  'reference/response-buffer.test.mjs': '1 2d233a87',
  'reference/sparse-proof.test.mjs': '2 1ef2bb9d',
  'reference/standalone-checkpoint-bound.test.mjs': '1 f731ec4c',
  'reference/subtree-consistency.test.mjs': '1 f731ec4c',
  'reference/subtree-large-u64-http.test.mjs': '4 85239389',
  'reference/subtree-max-carriage.test.mjs': '4 85239389',
  'reference/superseded-fixtures.mjs': '13 474e8925',
  'reference/tlog-commit.test.mjs': '4 740fc910',
  'reference/tlog-entries-fixtures.mjs': '2 fcc3c122',
  'reference/tlog-policy.test.mjs': '4 f6135953',
  'reference/tlog-proof-renewal-fixtures.mjs': '2 fcc3c122',
  'reference/tlog-proof.test.mjs': '1 5fd2d2dc',
  'reference/tlog-publish-consistency.test.mjs': '10 817e861e',
  'reference/tlog-tiles-fixtures.mjs': '1 c543ece8',
  'reference/transport-bounds.test.mjs': '1 f731ec4c',
  'reference/transport.test.mjs': '1 f731ec4c',
  'reference/utf8-names.test.mjs': '3 a82804e2',
  'reference/witness-collect-clock.test.mjs': '1 2c1f540e',
  'reference/witness-restore.test.mjs': '1 fa8f8d80',
  'reference/witness-timestamp-order.test.mjs': '1 59cb4005',
  'reference/zero-checkpoint-root.test.mjs': '6 a1c7d5ae',
  'tools/verify-add-checkpoint-vectors.py': '1 c543ece8',
  'tools/verify-add-log-key-policy-vectors.py': '1 2e1cfa82',
  'tools/verify-add-raw-utf8-vectors.py': '19 5fcb27f9',
  'tools/verify-add-root-extent-vectors.py': '6 98403930',
  'tools/verify-add-state-domain-vectors.py': '2 fcc3c122',
  'tools/verify-add-state-root-cas-vectors.py': '11 b2102574',
  'tools/verify-add-state-root-vectors.py': '11 7b885135',
  'tools/verify-add-state-snapshot-vectors.py': '13 b91b1498',
  'tools/verify-add-zero-root-storage-vectors.py': '4 0c764e48',
  'tools/verify-c2sp-key-id-vectors.py': '3 425b7e6c',
  'tools/verify-candidate-container-vectors.py': '4 0a3a769b',
  'tools/verify-checkpoint-accessor-vectors.py': '2 7974aec9',
  'tools/verify-checkpoint-extensions-vectors.py': '5 26fb75d1',
  'tools/verify-checkpoint-signature-count-vectors.py': '5 f409833f',
  'tools/verify-checkpoint-timestamp-zero-vectors.py': '1 c543ece8',
  'tools/verify-combined-capacity-vectors.py': '4 db77a242',
  'tools/verify-consistency-proxy-vectors.py': '17 a1f6dc1e',
  'tools/verify-consistency-zero-root-vectors.py': '10 1683880d',
  'tools/verify-context-root-vectors.py': '11 3e2f039e',
  'tools/verify-direct-config-import-vectors.py': '10 c9290de5',
  'tools/verify-direct-key-brand-vectors.py': '10 88ba2820',
  'tools/verify-extension-log-line-vectors.py': '4 6bb4074a',
  'tools/verify-http-key-snapshot-vectors.py': '4 097ea415',
  'tools/verify-key-forms-vectors.py': '1 c543ece8',
  'tools/verify-key-hint-buffer-vectors.py': '10 36413040',
  'tools/verify-key-hint-collision-vectors.py': '5 d7c1cd72',
  'tools/verify-log-key-id-buffer-vectors.py': '1 06f77ea3',
  'tools/verify-mixed-parameter-set-vectors.py': '1 c543ece8',
  'tools/verify-mldsa-key-id-collision-vectors.py': '3 2b404894',
  'tools/verify-mldsa87-log-key-vectors.py': '10 6f26995d',
  'tools/verify-monitor-65-vectors.py': '1 c543ece8',
  'tools/verify-monitor-checkpoint-vectors.py': '1 c543ece8',
  'tools/verify-monitor-origin-vectors.py': '4 730850eb',
  'tools/verify-names-and-comparisons-vectors.py': '1 2e1cfa82',
  'tools/verify-native-span-vectors.py': '7 dc605c9a',
  'tools/verify-proof-array-vectors.py': '15 c74053dd',
  'tools/verify-proof-buffer-vectors.py': '11 77af1352',
  'tools/verify-quorum-algorithm-vectors.py': '1 2e1cfa82',
  'tools/verify-raw-subtree-adapter-vectors.py': '8 d28b5fe7',
  'tools/verify-raw-utf8-request-vectors.py': '21 ceab58d3',
  'tools/verify-refusal-conditions-vectors.py': '2 677e97d1',
  'tools/verify-refusal-parts-vectors.py': '1 e19821e5',
  'tools/verify-response-buffer-vectors.py': '10 0a310649',
  'tools/verify-revoked-keyobject-vectors.py': '2 fcc3c122',
  'tools/verify-role-identifiers-vectors.py': '2 8b8f9ecc',
  'tools/verify-root-buffer-vectors.py': '11 fab2956c',
  'tools/verify-selected-key-snapshot-vectors.py': '8 7d375073',
  'tools/verify-server-key-snapshot-vectors.py': '2 fcc3c122',
  'tools/verify-subtree-boundary-matrix-vectors.py': '3 74e5aeee',
  'tools/verify-subtree-consistency-vectors.py': '4 85239389',
  'tools/verify-subtree-cross-runtime-checkpoint-vectors.py': '15 76ac5d86',
  'tools/verify-subtree-cross-runtime-vectors.py': '5 3aa360ab',
  'tools/verify-subtree-http-client-vectors.py': '4 c91cb3a4',
  'tools/verify-subtree-http-interop-vectors.py': '16 e5809904',
  'tools/verify-subtree-http-vectors.py': '3 8d3acbee',
  'tools/verify-subtree-large-u64-vectors.py': '3 74e5aeee',
  'tools/verify-subtree-live-sign-vectors.py': '10 71c53534',
  'tools/verify-subtree-max-carriage-vectors.py': '3 74e5aeee',
  'tools/verify-subtree-proof-limit-vectors.py': '3 74e5aeee',
  'tools/verify-subtree-python-http-vectors.py': '2 fcc3c122',
  'tools/verify-subtree-response-auth-vectors.py': '5 dd6e98db',
  'tools/verify-tlog-proof-vectors.py': '1 5fd2d2dc',
  'tools/verify-tlog-publish-vectors.py': '1 869c7835',
  'tools/verify-utf8-name-vectors.py': '15 d4793afc',
  'tools/verify-zero-checkpoint-root-vectors.py': '3 d0ae8658',
};

function placesOf(source, ids) {
  // The quotes are not consumed, so a literal that follows another one closely is found too.
  return [...source.matchAll(/(?<=(['"\x60]))[\w./:-]+(?=\1)/g)].map(match => match[0]).filter(id => ids.has(id)).sort();
}

function pinOf(places) {
  const digest = createHash('sha256').update(places.join('\n')).digest('hex');
  return `${places.length} ${digest.slice(0, 8)}`;
}

function vectorIds() {
  const ids = new Set();
  const walk = value => {
    if (value === null || typeof value !== 'object') return;
    if (typeof value.id === 'string') ids.add(value.id);
    Object.values(value).forEach(walk);
  };
  for (const name of readdirSync(new URL('../vectors/', import.meta.url)).filter(name => name.endsWith('.json'))) walk(JSON.parse(read(`vectors/${name}`)));
  return ids;
}

test('no test or verifier names a case in a new place', () => {
  const ids = vectorIds(), places = {};
  for (const [dir, pattern] of [['reference', /(?:\.test|-fixtures)\.mjs$/], ['tools', /^(?:verify-.*|superseded_index)\.py$/]]) {
    for (const name of readdirSync(new URL(`../${dir}/`, import.meta.url)).filter(name => pattern.test(name)).sort()) {
      if (name === 'superseded.test.mjs') continue;
      const path = `${dir}/${name}`, named = placesOf(read(path), ids);
      if (named.length) places[path] = pinOf(named);
    }
  }
  assert.deepEqual(places, namedPlaces,
    'Review changed case-ID literals. Put expectation replacements or compatibility options in superseded.json. Refresh the pins for other uses.');
});

test('case IDs are found in any plain quoted literal', () => {
  const ids = new Set(['one', 'two']);
  for (const source of ["{ 'one': 1 }", "['one']", 'new Map([["one", 1]])',
    "expected['one'] = 1", "{'a':'one'}", 'const id = `one`', "item.id === 'one'", "find('one')"]) {
    assert.deepEqual(placesOf(source, ids), ['one'], source);
  }
  assert.deepEqual(placesOf('const id = `one${suffix}`', ids), []);
  assert.notEqual(pinOf(placesOf("['one']", ids)), pinOf(placesOf("['two']", ids)));
});

test('the old checkpoint-follow override map names three cases', () => {
  const source = `const emptyRootRefusals = new Map([
    ['checkpoint-follow-stored-empty-tree-has-other-root', ['storedResult']],
    ['checkpoint-follow-received-empty-tree-has-other-root', ['receivedResult']],
    ['checkpoint-follow-both-empty-trees-have-other-root', ['storedResult', 'receivedResult']],
  ]);`;
  const ids = new Set([
    'checkpoint-follow-both-empty-trees-have-other-root',
    'checkpoint-follow-received-empty-tree-has-other-root',
    'checkpoint-follow-stored-empty-tree-has-other-root',
  ]);
  assert.deepEqual(placesOf(source, ids), [...ids]);
});
