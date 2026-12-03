import assert from 'node:assert/strict';

export function assertSelectedKey(selected, candidate, expectedSpki) {
  assert.notStrictEqual(selected, candidate);
  assert.equal(selected.asymmetricKeyType, 'ml-dsa-87');
  assert.deepEqual(selected.export({ format: 'der', type: 'spki' }), expectedSpki);
}
