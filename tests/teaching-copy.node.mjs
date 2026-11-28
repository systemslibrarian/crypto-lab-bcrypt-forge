import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const exhibits = readFileSync(new URL('../src/exhibits.ts', import.meta.url), 'utf8');
const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
const studentCopy = `${html}\n${exhibits}\n${readme}`;

test('counts cost iterations separately from ExpandKey calls', () => {
  assert.match(studentCopy, /2<sup>cost<\/sup> cost iterations/u);
  assert.match(studentCopy, /two full ExpandKey calls/u);
  assert.match(exhibits, /cost 12 = 4,096 cost iterations,[\s\S]{0,80}8,193 total ExpandKey calls/u);
  assert.doesNotMatch(studentCopy, /key-expansion rounds/u);
  assert.doesNotMatch(studentCopy, /4,096 key expansions/u);
});

test('scopes the 72-byte behavior and rejects silent truncation advice', () => {
  assert.match(studentCopy, /bcryptjs with current \$2b\$ behavior/u);
  assert.match(studentCopy, /reject an over-limit input/u);
  assert.doesNotMatch(studentCopy, /truncate-and-warn/u);
});

test('does not turn a dated minimum or local latency target into safety', () => {
  assert.match(studentCopy, /Meets OWASP’s Nov 2026 minimum/u);
  assert.match(studentCopy, /not a security boundary/u);
  assert.match(studentCopy, /concurrency, abuse\/DoS budget, and attacker assumptions/u);
  assert.doesNotMatch(studentCopy, /Safe zone/u);
  assert.doesNotMatch(studentCopy, /same cost per hash/u);
});

test('keeps framework and algorithm recommendations scoped to their sources', () => {
  assert.match(studentCopy, /Rails' `has_secure_password` depends on bcrypt/u);
  assert.doesNotMatch(studentCopy, /stack defaults to bcrypt \(Rails, PHP, Node\.js\)/u);
  assert.match(studentCopy, /Legacy only \(OWASP\)/u);
  assert.match(studentCopy, /PBKDF2 count is a demonstration workload, not current production guidance/u);
});

test('labels the timing demo as its implemented early-exit loop', () => {
  assert.match(html, /Naive early-exit loop/u);
  assert.match(exhibits, /Naive early-exit loop differs by/u);
  assert.doesNotMatch(`${html}\n${exhibits}`, /Naive ===/u);
});
