export function copyOwnSlots(array, length, code) {
  const copy = [];
  for (let index = 0; index < length; index++) {
    if (!Object.hasOwn(array, index)) throw Object.assign(new Error(code), { code });
    copy.push(array[index]);
  }
  return copy;
}
