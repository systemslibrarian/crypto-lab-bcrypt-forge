/** Breached-record key-recovery game for the Python Challenge. */
import bcrypt from 'bcryptjs';
import type { StudentGame, StudentQuery } from 'crypto-lab-hidden-bit/experiments';
import { COMMON_PASSWORDS, md5 } from './lib';

export type CrackMode = 'md5' | 'bcrypt4' | 'bcrypt8';
export const MODES: readonly CrackMode[] = ['md5', 'bcrypt4', 'bcrypt8'];
export const BUDGET = 1000;
export const UNITS: Record<CrackMode, number> = { md5: 1, bcrypt4: 16, bcrypt8: 256 };
const COST: Record<CrackMode, number> = { md5: 0, bcrypt4: 4, bcrypt8: 8 };
const encoder = new TextEncoder();
// ignoreBOM keeps a leading U+FEFF as text, as Python's strict UTF-8 decoder does in the kit.
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export interface CrackPlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: CrackPlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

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

export function makeRecord(mode: CrackMode, password: string, salt?: string): string {
  return mode === 'md5' ? md5(password) : bcrypt.hashSync(password, salt ?? bcrypt.genSaltSync(COST[mode]));
}

export function hashLike(mode: CrackMode, record: string, candidate: string): string {
  return mode === 'md5' ? md5(candidate) : bcrypt.hashSync(candidate, record.slice(0, 29));
}

function passwordBytes(raw: unknown): { bytes: Uint8Array; text: string } {
  if (!(raw instanceof Uint8Array)) {
    throw new TypeError('Return the password as bytes.');
  }
  if (raw.length < 1 || raw.length > 72) {
    throw new TypeError('Return the password as 1 to 72 UTF-8 bytes.');
  }
  try {
    const text = decoder.decode(raw);
    if (encoder.encode(text).length !== raw.length) throw new Error('non-canonical UTF-8');
    return { bytes: raw, text };
  } catch {
    throw new TypeError('Return the password as valid UTF-8 bytes.');
  }
}

function validCandidate(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  const bytes = encoder.encode(raw);
  // A lone surrogate is not text: TextEncoder would silently replace it, and the kit refuses it.
  if (decoder.decode(bytes) !== raw) return false;
  const length = bytes.length;
  return length >= 1 && length <= 72;
}

export async function createCrackChallenge(
  mode: CrackMode,
  platform: CrackPlatform = webPlatform,
): Promise<StudentGame<Uint8Array>> {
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
  const parseResult = (raw: unknown): Uint8Array => {
    checkOpen();
    try {
      return passwordBytes(raw).bytes;
    } catch (error) {
      return fail(error);
    }
  };
  return {
    oracles: Object.freeze({
      info: async (arg: unknown) => {
        checkOpen();
        if (arg !== null) return fail(new TypeError('Call info(None).'));
        return {
          record,
          scheme: mode === 'md5' ? 'MD5, unsalted' : `bcrypt, cost ${COST[mode]}`,
          units_per_guess: UNITS[mode],
          budget: BUDGET,
          wordlist: [...COMMON_PASSWORDS],
        };
      },
      hash: async (arg: unknown) => {
        checkOpen();
        let candidate: string;
        try {
          if (!validCandidate(arg)) throw new TypeError('hash expects a string of 1 to 72 UTF-8 bytes.');
          if (spent + UNITS[mode] > BUDGET) throw new RangeError(`This guess would exceed the budget of ${BUDGET} modeled work units.`);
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
    finish: (answer: Uint8Array) => {
      const guess = passwordBytes(parseResult(answer)).text;
      if (pending !== 0) return fail(new Error('Wait for every oracle query before returning an answer.'));
      closed = true;
      const won = mode === 'md5' ? md5(guess) === record : bcrypt.compareSync(guess, record);
      transcript.push({ method: 'all hash calls', input: `${guesses} guess${guesses === 1 ? '' : 'es'}`, output: `${spent} of ${BUDGET} work units used` });
      return {
        won,
        title: won ? 'Password recovered and confirmed by re-hashing' : 'Returned bytes do not match the record',
        detail: won ? 'Your answer, hashed again, gives exactly this record.' : 'Your answer, hashed again, gives a different record.',
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: mode, guesses, spent },
      };
    },
    dispose: () => { closed = true; },
  };
}
