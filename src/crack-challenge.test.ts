import { describe, expect, it } from 'vitest';
import bcrypt from 'bcryptjs';
import { BUDGET, createCrackChallenge, drawIndex, makeRecord, UNITS, type CrackMode, type CrackPlatform } from './crack-challenge';
import { COMMON_PASSWORDS } from './lib';
import { DICTIONARY_ATTACK } from './student-challenge';

/** Draws exactly the list index i (as the 2-byte value i), then nothing else. */
const pick = (i: number): CrackPlatform => ({ randomBytes: () => Uint8Array.of(i >> 8, i & 0xff) });
const compile = (src: string) => new Function(`${src}\nreturn attack;`)() as (o: unknown) => Promise<string>;
async function play(mode: CrackMode, i: number): Promise<boolean> {
  const game = await createCrackChallenge(mode, pick(i));
  return (await game.finish(game.parseResult(await compile(DICTIONARY_ATTACK)(game.oracles)))).won;
}

describe('cracking challenger', () => {
  it('draws a uniform list index by rejection', () => {
    const limit = Math.floor(65536 / 229) * 229;
    const script = [[limit >> 8, limit & 0xff], [0, 7]];
    expect(drawIndex(229, { randomBytes: () => Uint8Array.from(script.shift()!) })).toBe(7);
    expect(COMMON_PASSWORDS.length).toBe(229);
  });

  it('makes MD5 records matching an independent vector, and real bcrypt records at the stated cost', () => {
    // MD5('dragon'), computed independently with Python's hashlib.
    expect(makeRecord('md5', 'dragon')).toBe('8621ffdbc5698829397d97767ac13db3');
    const r4 = makeRecord('bcrypt4', 'dragon');
    expect(r4).toMatch(/^\$2[aby]\$04\$/);
    expect(bcrypt.compareSync('dragon', r4)).toBe(true);
    expect(makeRecord('bcrypt8', 'dragon')).toMatch(/^\$2[aby]\$08\$/);
  });

  it('hashes candidates with the record’s own salt, and wins only on the password', async () => {
    const game = await createCrackChallenge('bcrypt4', pick(9)); // 'dragon'
    const info = await game.oracles.info(null) as { record: string };
    expect(await game.oracles.hash('dragon')).toBe(info.record);
    expect(await game.oracles.hash('monkey')).not.toBe(info.record);
    expect((await game.finish('dragon')).won).toBe(true);
    const g2 = await createCrackChallenge('md5', pick(9));
    expect((await g2.finish('monkey')).won).toBe(false);
  });

  it('charges 1, 16 or 256 units per guess against a budget of 1,000', async () => {
    expect([UNITS.md5, UNITS.bcrypt4, UNITS.bcrypt8, BUDGET]).toEqual([1, 16, 256, 1000]);
    const g = await createCrackChallenge('bcrypt8', pick(0));
    for (let i = 0; i < 3; i++) await g.oracles.hash('x');
    await expect(g.oracles.hash('x')).rejects.toThrow('This guess would exceed the budget of 1000 work units.');
    await expect(g.oracles.info(null)).rejects.toThrow('This guess would exceed the budget of 1000 work units.');
  });

  it('refuses malformed calls with exact messages', async () => {
    const cases: [string, unknown, string][] = [
      ['hash', '', 'hash expects a string of 1 to 72 characters.'],
      ['hash', 'a'.repeat(73), 'hash expects a string of 1 to 72 characters.'],
      ['info', 1, 'Call info(null).'],
    ];
    for (const [oracle, arg, message] of cases) {
      const g = await createCrackChallenge('md5', pick(0));
      await expect((g.oracles as Record<string, (x: unknown) => Promise<unknown>>)[oracle](arg)).rejects.toThrow(message);
    }
    const g = await createCrackChallenge('md5', pick(0));
    expect(() => g.parseResult('')).toThrow('Return the password as a string of 1 to 72 characters.');
  });

  it('rejects a result while a query is outstanding, and closes after finish', async () => {
    const g = await createCrackChallenge('md5', pick(0));
    const inflight = g.oracles.hash('x');
    expect(() => g.finish('x')).toThrow('Await every oracle query before returning an answer.');
    await expect(inflight).rejects.toThrow('Await every oracle query before returning an answer.');
    const g2 = await createCrackChallenge('md5', pick(0));
    await g2.finish('x');
    await expect(g2.oracles.info(null)).rejects.toThrow('This game is already closed.');
  });
});

describe('worked program', () => {
  it('cracks every MD5 record, including the last word', async () => {
    for (const i of [0, 100, 228]) expect(await play('md5', i)).toBe(true);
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
