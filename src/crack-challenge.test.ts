import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import bcrypt from 'bcryptjs';
import fixtures from '../python/fixtures/vectors.json';
import {
  BUDGET,
  createCrackChallenge,
  drawIndex,
  hashLike,
  makeRecord,
  UNITS,
  type CrackMode,
  type CrackPlatform,
} from './crack-challenge';
import { COMMON_PASSWORDS } from './lib';
import { PYTHON_DICTIONARY_ATTACK, PYTHON_STARTER } from './student-challenge';

const encode = (text: string) => new TextEncoder().encode(text);
const pick = (i: number): CrackPlatform => ({ randomBytes: () => Uint8Array.of(i >> 8, i & 0xff) });

async function dictionaryProgram(game: Awaited<ReturnType<typeof createCrackChallenge>>): Promise<Uint8Array> {
  const info = await game.oracles.info(null) as {
    record: string;
    units_per_guess: number;
    budget: number;
    wordlist: string[];
  };
  let spent = 0;
  for (const word of info.wordlist) {
    if (spent + info.units_per_guess > info.budget) break;
    spent += info.units_per_guess;
    if (await game.oracles.hash(word) === info.record) return encode(word);
  }
  return encode(info.wordlist[0]!);
}

async function play(mode: CrackMode, index: number): Promise<boolean> {
  const game = await createCrackChallenge(mode, pick(index));
  return (await game.finish(game.parseResult(await dictionaryProgram(game)))).won;
}

describe('cracking challenger', () => {
  it('reproduces the shared browser and Python hash fixtures', () => {
    for (const fixture of fixtures) {
      expect(hashLike(fixture.mode as CrackMode, fixture.record, fixture.candidate)).toBe(fixture.candidateRecord);
    }
  });

  it('draws a uniform list index by rejection', () => {
    const limit = Math.floor(65536 / 229) * 229;
    const script = [[limit >> 8, limit & 0xff], [0, 7]];
    expect(drawIndex(229, { randomBytes: () => Uint8Array.from(script.shift()!) })).toBe(7);
    expect(COMMON_PASSWORDS.length).toBe(229);
  });

  it('makes MD5 records matching an independent vector, and real bcrypt records at the stated cost', () => {
    expect(makeRecord('md5', 'dragon')).toBe('8621ffdbc5698829397d97767ac13db3');
    const r4 = makeRecord('bcrypt4', 'dragon');
    expect(r4).toMatch(/^\$2[aby]\$04\$/);
    expect(bcrypt.compareSync('dragon', r4)).toBe(true);
    expect(makeRecord('bcrypt8', 'dragon')).toMatch(/^\$2[aby]\$08\$/);
  });

  it('hashes candidates with the record’s own salt, and wins only on exact password bytes', async () => {
    const game = await createCrackChallenge('bcrypt4', pick(9));
    const info = await game.oracles.info(null) as { record: string };
    expect(await game.oracles.hash('dragon')).toBe(info.record);
    expect(await game.oracles.hash('monkey')).not.toBe(info.record);
    expect((await game.finish(encode('dragon'))).won).toBe(true);
    const wrong = await createCrackChallenge('md5', pick(9));
    expect((await wrong.finish(encode('monkey'))).won).toBe(false);
  });

  it('charges 1, 16 or 256 modeled units per guess against a budget of 1,000', async () => {
    expect([UNITS.md5, UNITS.bcrypt4, UNITS.bcrypt8, BUDGET]).toEqual([1, 16, 256, 1000]);
    const game = await createCrackChallenge('bcrypt8', pick(0));
    for (let i = 0; i < 3; i += 1) await game.oracles.hash('x');
    await expect(game.oracles.hash('x')).rejects.toThrow('exceed the budget of 1000 modeled work units');
    await expect(game.oracles.info(null)).rejects.toThrow('exceed the budget of 1000 modeled work units');
  });

  it('refuses malformed calls and result bytes with exact messages', async () => {
    const calls: [string, unknown, string][] = [
      ['hash', '', 'hash expects a string of 1 to 72 UTF-8 bytes.'],
      ['hash', 'é'.repeat(37), 'hash expects a string of 1 to 72 UTF-8 bytes.'],
      ['info', 1, 'Call info(None).'],
    ];
    for (const [oracle, arg, message] of calls) {
      const game = await createCrackChallenge('md5', pick(0));
      await expect((game.oracles as Record<string, (value: unknown) => Promise<unknown>>)[oracle]!(arg)).rejects.toThrow(message);
    }
    const wrongType = await createCrackChallenge('md5', pick(0));
    expect(() => wrongType.parseResult('123456')).toThrow('Return the password as bytes.');
    for (const answer of [new Uint8Array(), new Uint8Array(73), Uint8Array.of(0xff)]) {
      const game = await createCrackChallenge('md5', pick(0));
      expect(() => game.parseResult(answer)).toThrow(/Return the password as/);
    }
  });

  it('rejects a result while a query is outstanding, and closes after finish', async () => {
    const game = await createCrackChallenge('md5', pick(0));
    const inflight = game.oracles.hash('x');
    expect(() => game.finish(encode('x'))).toThrow('Wait for every oracle query before returning an answer.');
    await expect(inflight).rejects.toThrow('Wait for every oracle query before returning an answer.');
    const closed = await createCrackChallenge('md5', pick(0));
    await closed.finish(encode('x'));
    await expect(closed.oracles.info(null)).rejects.toThrow('This game is already closed.');
  });
});

describe('cracking challenger: limits, disclosure and randomness', () => {
  it('discloses only the record, scheme, charge, budget and word list, and info() is free', async () => {
    const expected = [['md5', 'MD5, unsalted', 1], ['bcrypt4', 'bcrypt, cost 4', 16], ['bcrypt8', 'bcrypt, cost 8', 256]] as const;
    for (const [mode, scheme, units] of expected) {
      const game = await createCrackChallenge(mode, pick(9));
      for (let i = 0; i < 5; i += 1) await game.oracles.info(null);
      const info = await game.oracles.info(null) as Record<string, unknown>;
      expect(Object.keys(info).sort()).toEqual(['budget', 'record', 'scheme', 'units_per_guess', 'wordlist']);
      expect([info.scheme, info.units_per_guess, info.budget]).toEqual([scheme, units, 1000]);
      expect(info.wordlist).toEqual([...COMMON_PASSWORDS]);
      expect(JSON.stringify({ ...info, wordlist: [] })).not.toContain('dragon');
    }
  });

  async function guessesAllowed(mode: CrackMode, withInfo: boolean): Promise<number> {
    const game = await createCrackChallenge(mode, pick(0));
    let allowed = 0;
    try {
      for (;;) {
        if (withInfo) await game.oracles.info(null);
        await game.oracles.hash('x');
        allowed += 1;
      }
    } catch (error) {
      expect(String(error)).toContain('exceed the budget of 1000 modeled work units');
    }
    return allowed;
  }

  it('allows exactly the guesses that fit the budget: 1,000 MD5 and 62 at cost 4, with info() free', async () => {
    expect(await guessesAllowed('md5', true)).toBe(1000);
    expect(await guessesAllowed('bcrypt4', false)).toBe(62);
  });

  it('refuses a correct answer after a refused call, even when the program caught the error', async () => {
    const game = await createCrackChallenge('bcrypt8', pick(0));
    for (let i = 0; i < 3; i += 1) await game.oracles.hash('x');
    await game.oracles.hash('x').catch(() => undefined);
    expect(() => game.parseResult(encode('123456'))).toThrow('exceed the budget of 1000 modeled work units');
  });

  it('draws every game’s password with crypto.getRandomValues, fresh for each game', async () => {
    const spy = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const records = new Set<string>();
    try {
      for (let i = 0; i < 40; i += 1) {
        const game = await createCrackChallenge('md5');
        records.add((await game.oracles.info(null) as { record: string }).record);
      }
      expect(spy).toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
    // 40 uniform draws from 229 words give about 37 different words; 20 or fewer is practically impossible.
    expect(records.size).toBeGreaterThan(20);
  });

  it('refuses a lone surrogate as a candidate, as the kit does', async () => {
    const game = await createCrackChallenge('md5', pick(0));
    await expect(game.oracles.hash('\ud800')).rejects.toThrow('hash expects a string of 1 to 72 UTF-8 bytes.');
  });

  it('keeps a leading byte order mark as text, so such an answer loses instead of failing', async () => {
    const game = await createCrackChallenge('md5', pick(0));
    const answer = Uint8Array.of(0xef, 0xbb, 0xbf, ...encode('123456'));
    const parsed = (() => { try { return game.parseResult(answer); } catch { return null; } })();
    expect(parsed).not.toBeNull();
    expect((await game.finish(parsed!)).won).toBe(false);
  });

  it('keeps the password and the salt out of the post-game record, and explains both outcomes', async () => {
    const game = await createCrackChallenge('bcrypt4', pick(9));
    const info = await game.oracles.info(null) as { record: string };
    await game.oracles.hash('123456');
    const won = await game.finish(encode('dragon'));
    expect(won.won).toBe(true);
    expect(won.record).toEqual({ construction: 'bcrypt4', guesses: 1, spent: 16 });
    expect(won.queries).toEqual([{ method: 'all hash calls', input: '1 guess', output: '16 of 1000 work units used' }]);
    const text = JSON.stringify({ queries: won.queries, record: won.record, title: won.title, detail: won.detail });
    expect(text).not.toContain('dragon');
    expect(text).not.toContain(info.record.slice(7, 29));
    expect([won.title, won.detail]).toEqual(['Password recovered and confirmed by re-hashing', 'Your answer, hashed again, gives exactly this record.']);
    const lost = await (await createCrackChallenge('md5', pick(9))).finish(encode('monkey'));
    expect([lost.won, lost.title, lost.detail]).toEqual([false, 'Returned bytes do not match the record', 'Your answer, hashed again, gives a different record.']);
  });

  it('ships the same starter and worked program on the page and in the kit', () => {
    expect(readFileSync('python/starters/recover.py', 'utf8')).toBe(PYTHON_STARTER);
    expect(readFileSync('python/solutions/dictionary.py', 'utf8')).toBe(PYTHON_DICTIONARY_ATTACK);
  });
});

describe('worked program', () => {
  it('cracks every MD5 record, including the last word', async () => {
    for (const index of [0, 100, 228]) expect(await play('md5', index)).toBe(true);
  });
  it('cracks bcrypt cost 4 exactly for the first 62 words', async () => {
    expect(await play('bcrypt4', 61)).toBe(true);
    expect(await play('bcrypt4', 62)).toBe(false);
  });
  it('cracks bcrypt cost 8 exactly for the first 3 words', async () => {
    expect(await play('bcrypt8', 2)).toBe(true);
    expect(await play('bcrypt8', 3)).toBe(false);
  });
});
