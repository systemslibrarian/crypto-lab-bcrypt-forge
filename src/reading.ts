import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). Scoped sections
 * were read before these notes were written. Metadata was checked on 11 December 2026; the arXiv
 * DOI resolved through DataCite after Crossref returned 404, and DOI-less records use their
 * official archives. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at two sources from inside its own panel. It names each one by
 * its DOI (or official source) in the Further reading list, with the short name the card's link shows. */
const DAHASH = '10.48550/arXiv.2101.10374';
const BCRYPT = 'https://www.usenix.org/legacy/event/usenix99/full_papers/provos/provos.pdf';

function paperFromList(key: string, short: string): ReadingPaper {
  const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === key);
  if (!record) throw new Error(`The Challenge cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId,
    checkedUtc: record.checkedUtc,
  };
}

/** The sentences the Challenge card shows; the same sentence closes that source's note in src/reading.json. */
export const EXHIBIT_NOTES = {
  challenge: [
    { paper: DAHASH, why: 'The cost model and nonuniform password distributions show why this lab’s uniform 229-word rates must not be generalized to real users.' },
    { paper: BCRYPT, why: 'Use the original salt and cost construction to distinguish reusable MD5 work from record-specific bcrypt guesses.' },
  ],
} as const;

const EXHIBIT_READING: ReadingData = {
  papers: {
    [DAHASH]: paperFromList(DAHASH, 'Bai and Blocki (2021)'),
    [BCRYPT]: paperFromList(BCRYPT, 'Provos and Mazières (1999)'),
  },
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}
