/**
 * Breached-record challenge for the student Attack Challenge (GAME-SEARCH).
 *
 * Each game stores one password, drawn uniformly from this lab's own
 * COMMON_PASSWORDS list, and leaks its record. The program has a compute budget
 * of 1,000 work units and a hash oracle that hashes a candidate exactly the way
 * the record was made. One MD5 costs 1 unit; one bcrypt hash at cost c costs
 * 2^c units, which is how bcrypt's cost factor scales its work.
 *
 *   md5      unsalted MD5: 1 unit per guess
 *   bcrypt4  bcrypt, cost 4: 16 units per guess
 *   bcrypt8  bcrypt, cost 8: 256 units per guess
 */
import bcrypt from 'bcryptjs';
import type { StudentGame, StudentQuery } from 'crypto-lab-hidden-bit/experiments';
import { COMMON_PASSWORDS, md5 } from './lib';

export type CrackMode = 'md5' | 'bcrypt4' | 'bcrypt8';
export const MODES: readonly CrackMode[] = ['md5', 'bcrypt4', 'bcrypt8'];
export const BUDGET = 1000;
export const UNITS: Record<CrackMode, number> = { md5: 1, bcrypt4: 16, bcrypt8: 256 };
const COST: Record<CrackMode, number> = { md5: 0, bcrypt4: 4, bcrypt8: 8 };

export interface CrackPlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: CrackPlatform = {
  randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
};

/** A uniform index into the list, by rejection from two random bytes. */
export function drawIndex(size: number, platform: CrackPlatform): number {
  const limit = Math.floor(65536 / size) * size;
  for (;;) {
    const b = platform.randomBytes(2);
    if (!(b instanceof Uint8Array) || b.length !== 2) throw new Error('Random source returned an invalid byte string.');
    const v = (b[0]! << 8) | b[1]!;
    if (v < limit) return v % size;
  }
}

export function makeRecord(mode: CrackMode, password: string): string {
  return mode === 'md5' ? md5(password) : bcrypt.hashSync(password, bcrypt.genSaltSync(COST[mode]));
}

function hashLike(mode: CrackMode, record: string, candidate: string): string {
  // bcrypt: hash with the record's own salt (its first 29 characters), as a cracker must.
  return mode === 'md5' ? md5(candidate) : bcrypt.hashSync(candidate, record.slice(0, 29));
}

export async function createCrackChallenge(mode: CrackMode, platform: CrackPlatform = webPlatform): Promise<StudentGame<string>> {
  if (!MODES.includes(mode)) throw new TypeError('Unknown construction.');
  const password = COMMON_PASSWORDS[drawIndex(COMMON_PASSWORDS.length, platform)]!;
  const record = makeRecord(mode, password);
  const transcript: StudentQuery[] = [];
  let spent = 0;
  let guesses = 0;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const parseResult = (raw: unknown): string => {
    checkOpen();
    if (typeof raw !== 'string' || raw.length < 1 || raw.length > 72) {
      return fail(new TypeError('Return the password as a string of 1 to 72 characters.'));
    }
    return raw;
  };
  return {
    oracles: Object.freeze({
      info: async (arg: unknown) => {
        checkOpen();
        if (arg !== null) return fail(new TypeError('Call info(null).'));
        return { record, scheme: mode === 'md5' ? 'MD5, unsalted' : `bcrypt, cost ${COST[mode]}`, unitsPerGuess: UNITS[mode], budget: BUDGET, wordlist: [...COMMON_PASSWORDS] };
      },
      hash: async (arg: unknown) => {
        checkOpen();
        let candidate: string;
        try {
          if (typeof arg !== 'string' || arg.length < 1 || arg.length > 72) throw new TypeError('hash expects a string of 1 to 72 characters.');
          if (spent + UNITS[mode] > BUDGET) throw new RangeError(`This guess would exceed the budget of ${BUDGET} work units.`);
          spent += UNITS[mode];
          guesses += 1;
          candidate = arg;
        } catch (error) {
          return fail(error);
        }
        pending += 1;
        try {
          await Promise.resolve();
          const out = hashLike(mode, record, candidate);
          checkOpen();
          return out;
        } catch (error) {
          return fail(error);
        } finally {
          pending -= 1;
        }
      },
    }),
    parseResult,
    finish: (answer: string) => {
      const guess = parseResult(answer);
      if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'));
      closed = true;
      // Confirmed by re-hashing the answer exactly as the record was made.
      const won = mode === 'md5' ? md5(guess) === record : bcrypt.compareSync(guess, record);
      transcript.push({ method: 'hash', input: `${guesses} guess${guesses === 1 ? '' : 'es'}`, output: `${spent} of ${BUDGET} units` });
      return {
        won,
        title: won ? 'Password recovered and confirmed by re-hashing' : 'Not the password',
        detail: won ? `“${password}”` : `The record was the hash of “${password}”.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: mode, guesses, spent },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
