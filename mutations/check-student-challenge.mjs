/**
 * Student Challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same
 * name; the restored source must pass the same tests it passed before.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'bcrypt-forge-challenge-mutations-'));
const C = "src/crack-challenge.ts";
const TESTS = ["src/crack-challenge.test.ts"];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([C].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  "scorer accepts any answer": "hashes candidates with the record\u2019s own salt, and wins only on exact password bytes",
  "bcrypt oracle uses a fresh salt": "hashes candidates with the record\u2019s own salt, and wins only on exact password bytes",
  "biased index": "draws a uniform list index by rejection",
  "cost 8 charged as cost 4": "charges 1, 16 or 256 modeled units per guess against a budget of 1,000",
  "cost 4 charged as MD5": "charges 1, 16 or 256 modeled units per guess against a budget of 1,000",
  "record cost lower than stated": "makes MD5 records matching an independent vector, and real bcrypt records at the stated cost",
  "budget overrun permitted": "charges 1, 16 or 256 modeled units per guess against a budget of 1,000",
  "forgotten sticky failure": "charges 1, 16 or 256 modeled units per guess against a budget of 1,000",
  "empty candidate accepted": "refuses malformed calls and result bytes with exact messages",
  "non-null info accepted": "refuses malformed calls and result bytes with exact messages",
  "wrong result type accepted": "refuses malformed calls and result bytes with exact messages",
  "empty result accepted": "refuses malformed calls and result bytes with exact messages",
  "73-byte result accepted": "refuses malformed calls and result bytes with exact messages",
  "invalid UTF-8 accepted": "refuses malformed calls and result bytes with exact messages",
  "scored with a query outstanding": "rejects a result while a query is outstanding, and closes after finish",
  "game stays open after finish": "rejects a result while a query is outstanding, and closes after finish",
  "info reveals the password": "discloses only the record, scheme, charge, budget and word list, and info() is free",
  "info charges work units": "allows exactly the guesses that fit the budget: 1,000 MD5 and 62 at cost 4, with info() free",
  "budget refuses the last guess that fits": "allows exactly the guesses that fit the budget: 1,000 MD5 and 62 at cost 4, with info() free",
  "fixed password on the page": "draws every game\u2019s password with crypto.getRandomValues, fresh for each game",
  "non-crypto randomness": "draws every game\u2019s password with crypto.getRandomValues, fresh for each game",
  "lone surrogate accepted": "refuses a lone surrogate as a candidate, as the kit does",
  "byte order mark stripped": "keeps a leading byte order mark as text, so such an answer loses instead of failing",
  "record leaks the password": "keeps the password and the salt out of the post-game record, and explains both outcomes",
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ["scorer accepts any answer", [[C, "const won = mode === 'md5' ? md5(guess) === record : bcrypt.compareSync(guess, record);", "const won = mode === 'md5' ? md5(guess).length === record.length : bcrypt.compareSync(guess, record);"]]],
  ["bcrypt oracle uses a fresh salt", [[C, "bcrypt.hashSync(candidate, record.slice(0, 29))", "bcrypt.hashSync(candidate, bcrypt.genSaltSync(4))"]]],
  ["biased index", [[C, "if (v < limit) return v % size;", "return v % size;"]]],
  ["cost 8 charged as cost 4", [[C, "bcrypt8: 256 }", "bcrypt8: 16 }"]]],
  ["cost 4 charged as MD5", [[C, "bcrypt4: 16, bcrypt8", "bcrypt4: 1, bcrypt8"]]],
  ["record cost lower than stated", [[C, "const COST: Record<CrackMode, number> = { md5: 0, bcrypt4: 4, bcrypt8: 8 };", "const COST: Record<CrackMode, number> = { md5: 0, bcrypt4: 4, bcrypt8: 4 };"]]],
  ["budget overrun permitted", [[C, "if (spent + UNITS[mode] > BUDGET) throw", "if (spent > BUDGET) throw"]]],
  ["forgotten sticky failure", [[C, "if (failure) throw failure;", "if (false) throw failure;"]]],
  ["empty candidate accepted", [[C, "return length >= 1 && length <= 72;", "return length >= 0 && length <= 72;"]]],
  ["non-null info accepted", [[C, "if (arg !== null) return fail", "if (false && arg !== null) return fail"]]],
  ["wrong result type accepted", [
    [C, "if (!(raw instanceof Uint8Array)) {", "if (!(raw instanceof Uint8Array) && typeof raw !== 'string') {"],
    [C, "const text = decoder.decode(raw);", "const text = decoder.decode(raw as Uint8Array);"],
    [C, "return { bytes: raw, text };", "return { bytes: raw as Uint8Array, text };"],
  ]],
  ["empty result accepted", [[C, "raw.length < 1", "raw.length < 0"]]],
  ["73-byte result accepted", [[C, "raw.length > 72", "raw.length > 73"]]],
  ["invalid UTF-8 accepted", [
    [C, "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })", "new TextDecoder('utf-8', { ignoreBOM: true })"],
    [C, "if (encoder.encode(text).length !== raw.length) throw", "if (false) throw"],
  ]],
  ["scored with a query outstanding", [[C, "if (pending !== 0) return fail(", "if (false) return fail("]]],
  ["game stays open after finish", [[C, "if (closed) throw new Error('This game is already closed.');", "if (closed && failure) throw new Error('This game is already closed.');"]]],
  ["info reveals the password", [[C, "          wordlist: [...COMMON_PASSWORDS],", "          wordlist: [...COMMON_PASSWORDS],\n          password,"]]],
  ["info charges work units", [[C, "if (arg !== null) return fail(new TypeError('Call info(None).'));", "if (arg !== null) return fail(new TypeError('Call info(None).'));\n        spent += 1;"]]],
  ["budget refuses the last guess that fits", [[C, "if (spent + UNITS[mode] > BUDGET) throw", "if (spent + UNITS[mode] >= BUDGET) throw"]]],
  ["fixed password on the page", [[C, "const password = COMMON_PASSWORDS[drawIndex(COMMON_PASSWORDS.length, platform)]!;", "const password = COMMON_PASSWORDS[platform === webPlatform ? 0 : drawIndex(COMMON_PASSWORDS.length, platform)]!;"]]],
  ["non-crypto randomness", [[C, "randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n))", "randomBytes: (n) => Uint8Array.from({ length: n }, () => Math.floor(Math.random() * 256))"]]],
  ["lone surrogate accepted", [[C, "if (decoder.decode(bytes) !== raw) return false;", "if (false) return false;"]]],
  ["byte order mark stripped", [[C, "{ fatal: true, ignoreBOM: true }", "{ fatal: true, ignoreBOM: false }"]]],
  ["record leaks the password", [[C, "record: { construction: mode, guesses, spent },", "record: { construction: mode, guesses, spent, password },"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  validationCommand: 'npm run build',
  baselineBundle: null,
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function productionBundle() {
  const assets = join(temporary, 'dist', 'assets');
  const candidates = readdirSync(assets)
    .filter((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name))
    .map((name) => join(assets, name))
    .filter((file) => statSync(file).isFile());
  if (candidates.length !== 1) throw new Error(`Expected one production index bundle; found ${candidates.length}.`);
  return { file: candidates[0].slice(temporary.length + 1), sha256: digest(readFileSync(candidates[0])) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baselineBundle = productionBundle();
  evidence.baselineBundle = baselineBundle;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = productionBundle();
    if (mutatedBundle.sha256 === baselineBundle.sha256) throw new Error(`Mutation ${name} did not change the production bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      baselineBundleSha256: baselineBundle.sha256,
      mutatedBundleSha256: mutatedBundle.sha256,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  const restoredBundle = productionBundle();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  evidence.restoredBundle = restoredBundle;
  evidence.restoredBundleMatchesBaseline = restoredBundle.sha256 === baselineBundle.sha256;
  evidence.restored &&= evidence.restoredBundleMatchesBaseline;
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), JSON.stringify(evidence, null, 2) + '\n');
  rmSync(temporary, { recursive: true, force: true });
}
