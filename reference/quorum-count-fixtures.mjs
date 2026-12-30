import assert from 'node:assert/strict';

export { countingForCase } from './superseded-fixtures.mjs';

export function removeCountMarker(result, settings) {
  if (settings?.countMlDsa44 && result) {
    assert.equal(result.mlDsa44Counted, true);
    delete result.mlDsa44Counted;
  }
  return result;
}
