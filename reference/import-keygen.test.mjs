import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

// Every non-test reference module must import while every key-generation entry
// point throws, so loading the reference never creates a key.
const directory = new URL('./', import.meta.url);
const modules = readdirSync(directory).filter(name => name.endsWith('.mjs') && !name.endsWith('.test.mjs')).sort();
const child = `
import crypto from 'node:crypto';
import module from 'node:module';
import { pathToFileURL } from 'node:url';
const refuse = name => () => { throw new Error('KEY_GENERATION_AT_IMPORT ' + name); };
for (const name of ['generateKeyPairSync', 'generateKeyPair', 'generateKeySync', 'generateKey']) crypto[name] = refuse(name);
crypto.webcrypto.subtle.generateKey = refuse('subtle.generateKey');
module.syncBuiltinESMExports();
const { generateKeyPairSync } = await import('node:crypto');
let refused = false;
try { generateKeyPairSync('ed25519'); } catch { refused = true; }
if (!refused) throw new Error('stub not installed');
for (const file of process.argv.slice(1)) await import(pathToFileURL(file).href);
console.log('imported ' + (process.argv.length - 1));
`;

test('reference modules import without generating keys', () => {
  assert.ok(modules.includes('extension.mjs') && modules.includes('transport.mjs'));
  const files = modules.map(name => fileURLToPath(new URL(name, directory)));
  const output = execFileSync(process.execPath, ['--input-type=module', '-e', child, ...files], { encoding: 'utf8' });
  assert.equal(output.trim(), `imported ${modules.length}`);
});
