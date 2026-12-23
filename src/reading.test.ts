import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_NOTES, READING_LIST } from './reading';

const page = readFileSync('index.html', 'utf8');
const challenge = readFileSync('src/student-challenge.ts', 'utf8');
const readme = readFileSync('README.md', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');
const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
const generated = page.slice(page.indexOf(START), page.indexOf(END));

/** The exhibits the notes name, and the panel each one is on the page. */
const exhibitIds: Readonly<Record<string, string>> = {
  'Anatomy and key schedule': 'panel-1',
  'Local benchmark': 'panel-3',
  'Verify timing': 'panel-4',
  'Password-hashing context': 'panel-5',
  'Attack demo': 'panel-6',
  Challenge: 'challenge',
};
const exhibitName = new RegExp(`(?:${Object.keys(exhibitIds).join('|')})(?=: )`, 'gu');

const markerOf = (record: (typeof READING_LIST)[number]): string => (record.doi ? `doi:${record.doi}` : record.officialSource!);

describe('Further reading data', () => {
  it('pins the reviewed DOI and official-source set in rendered order', () => {
    expect(READING_LIST.flatMap((record) => record.doi ? [record.doi] : [])).toEqual([
      '10.1145/1455526.1455530',
      '10.1145/359168.359172',
      '10.1007/978-3-540-45146-4_36',
      '10.48550/arXiv.2101.10374',
    ]);
    expect(READING_LIST.flatMap((record) => record.officialSource ? [record.officialSource] : [])).toEqual([
      'https://www.usenix.org/legacy/event/usenix99/full_papers/provos/provos.pdf',
      'https://eprint.iacr.org/2015/265',
      'https://eprint.iacr.org/2015/139',
      'https://eprint.iacr.org/2016/104',
    ]);
    let prior = -1;
    for (const record of READING_LIST) {
      const offset = generated.indexOf(markerOf(record));
      expect(offset).toBeGreaterThan(prior);
      prior = offset;
    }
  });

  it('maps every note to a real exhibit and keeps Challenge notes free of decimal fractions', () => {
    const named = new Set<string>();
    for (const record of READING_LIST) {
      const names = record.note.match(exhibitName) ?? [];
      expect(record.note.startsWith(`${names[0]}: `)).toBe(true);
      for (const name of names) named.add(name);
    }
    expect([...named].sort()).toEqual(Object.keys(exhibitIds).sort());
    for (const id of Object.values(exhibitIds)) {
      expect(id === 'challenge' ? challenge : page).toContain(id === 'challenge' ? "panel.id = 'challenge'" : `id="${id}"`);
    }
    for (const note of EXHIBIT_NOTES.challenge) {
      expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
      // The Challenge card's sentence is the one that closes that source's note.
      const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === note.paper);
      expect(record?.note.endsWith(`Challenge: ${note.why}`)).toBe(true);
    }
  });

  it('keeps README and worksheet lists synchronized with the reading data', () => {
    const list = readme.slice(readme.indexOf(START), readme.indexOf(END));
    for (const record of READING_LIST) {
      expect(list).toContain(markerOf(record));
      expect(worksheet).toContain(markerOf(record));
    }
    expect(worksheet.trim().split('\n').at(-1)).toContain('eprint.iacr.org/2016/104');
  });
});
