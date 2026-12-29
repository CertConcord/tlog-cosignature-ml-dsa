// What a synchronous callback of a caller gives. Not a public entry point.
import { types as utilTypes } from 'node:util';

const { then } = Promise.prototype, ignore = () => {};

// Gives `value` back, or undefined for a promise, which is a wrong value. No member of the promise
// is read here; `then` itself reads its constructor. The rejection of an ordinary promise is taken up
// here, because nobody else waits for it. `then` can run code of the caller through the constructor
// of the promise. If that throws, the rejection stays unhandled. Both handlers are given: without the
// first one, the value of the promise would go to a second promise, which can be rejected too. An
// object that only has a `then` method is not touched.
export function syncValue(value) {
  if (!utilTypes.isPromise(value)) return value;
  try { Reflect.apply(then, value, [ignore, ignore]); } catch { /* it stays a wrong value */ }
  return undefined;
}
