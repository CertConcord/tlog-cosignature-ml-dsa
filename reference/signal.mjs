// Recognizes an AbortSignal before it is used. Not a public entry point.
import { types as utilTypes } from 'node:util';

const { prototype } = AbortSignal;
const aborted = Object.getOwnPropertyDescriptor(prototype, 'aborted').get;

// An object that only inherits from the prototype passes `instanceof` and fails at its first use.
// The getter refuses it. `instanceof` and the getter run the code of a Proxy, also of one in the
// prototype chain, so the value must be no Proxy and its prototype must be the one of all signals.
// The getter reads an own property, so an own accessor is refused before it could run. A copy of
// this one property as a data property still passes.
export function isAbortSignal(value) {
  if (utilTypes.isProxy(value)) return false;
  try {
    if (Object.getPrototypeOf(value) !== prototype) return false;
    if (Reflect.ownKeys(value).some(key => !Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value'))) return false;
    Reflect.apply(aborted, value, []);
    return true;
  } catch { return false; }
}
