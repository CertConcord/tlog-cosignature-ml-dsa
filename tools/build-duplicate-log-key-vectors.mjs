// Rebuild monitor-note bytes from the frozen add-checkpoint request and reply.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const source = JSON.parse(readFileSync(new URL('../vectors/add-checkpoint.json', import.meta.url)));
const item = source.cases.find(value => value.id === 'add-first-cosign-0-to-7');
if (!item || item.status !== 200 || item.stateSize !== 0) throw new Error('source case');
const request = Buffer.from(item.wireUtf8Hex, 'hex');
const response = Buffer.from(item.responseUtf8Hex, 'hex');
const separator = request.indexOf(Buffer.from('\n\n'));
if (separator < 0) throw new Error('request separator');
const note = request.subarray(separator + 2);
const noteSeparator = note.indexOf(Buffer.from('\n\n'));
if (noteSeparator < 0) throw new Error('note separator');
const body = note.subarray(0, noteSeparator + 1);
const logLine = note.subarray(noteSeparator + 2);
if (logLine.toString('utf8').split('\n').length !== 2 || !response.toString('utf8').endsWith('\n'))
  throw new Error('signature lines');
const monitor = Buffer.concat([body, Buffer.from('\n'), logLine, response]);
const duplicate = Buffer.concat([body, Buffer.from('\n'), logLine, logLine, response]);
const sha = value => createHash('sha256').update(value).digest('hex');
const vector = {
  schemaVersion: 1,
  sourceCase: item.id,
  requestUtf8Hex: request.toString('hex'), requestSha256: sha(request),
  responseUtf8Hex: response.toString('hex'), responseSha256: sha(response),
  logLineUtf8Hex: logLine.toString('hex'), logLineSha256: sha(logLine),
  monitorNoteUtf8Hex: monitor.toString('hex'), monitorNoteSha256: sha(monitor),
  duplicateNoteUtf8Hex: duplicate.toString('hex'), duplicateNoteSha256: sha(duplicate),
  cases: [
    { id: 'duplicate-log-key-single', trustedKeyCount: 1, expected: 'VALID' },
    { id: 'duplicate-log-key-pair', trustedKeyCount: 2, expected: 'VALID' },
    { id: 'duplicate-log-key-triplet', trustedKeyCount: 3, expected: 'VALID' },
    { id: 'duplicate-log-key-historical-note', trustedKeyCount: 2, expected: 'CHECKPOINT_DUPLICATE_SIGNATURE' },
  ],
};
writeFileSync(new URL('../vectors/duplicate-log-key.json', import.meta.url), JSON.stringify(vector, null, 2) + '\n');
console.log('Frozen monitor notes', monitor.length, duplicate.length, sha(monitor), sha(duplicate));
