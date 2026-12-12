import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Scoped sections were read before these notes were written. Metadata was
 * checked on 11 December 2026; the arXiv DOI resolved through DataCite after
 * Crossref returned 404, and DOI-less records use their official archives. */
export const READING_DATA = {
  papers: {
    bcrypt: {
      url: 'https://www.usenix.org/legacy/event/usenix99/full_papers/provos/provos.pdf',
      cite: 'Niels Provos and David Mazières, “A Future-Adaptable Password Scheme,” Proceedings of the FREENIX Track: 1999 USENIX Annual Technical Conference, 1999, pp. 81–91',
      short: 'Provos and Mazières (1999)',
      library: 'CL18645',
      checkedUtc: '2026-12-11',
    },
    phc: {
      url: 'https://eprint.iacr.org/2015/265',
      cite: 'George Hatzivasilis, Ioannis Papaefstathiou and Charalampos Manifavas, “Password Hashing Competition - Survey and Benchmark,” IACR Cryptology ePrint Archive, Report 2015/265, 2015',
      short: 'Hatzivasilis et al. (2015)',
      library: 'CL471',
      checkedUtc: '2026-12-11',
    },
    performance: {
      url: 'https://eprint.iacr.org/2015/139',
      cite: 'Donghoon Chang, Arpan Jati, Sweta Mishra and Somitra Kumar Sanadhya, “Performance Analysis of Some Password Hashing Schemes,” IACR Cryptology ePrint Archive, Report 2015/139, 2015',
      short: 'Chang et al. (2015)',
      library: 'CL9775',
      checkedUtc: '2026-12-11',
    },
    argon2: {
      url: 'https://eprint.iacr.org/2016/104',
      cite: 'Jos Wetzels, “Open Sesame: The Password Hashing Competition and Argon2,” IACR Cryptology ePrint Archive, Report 2016/104, 2016',
      short: 'Wetzels (2016)',
      library: 'CL256',
      checkedUtc: '2026-12-11',
    },
    dahash: {
      doi: '10.48550/arXiv.2101.10374',
      cite: 'Wenjie Bai and Jeremiah Blocki, “DAHash: Distribution Aware Tuning of Password Hashing Costs,” arXiv, 2021',
      short: 'Bai and Blocki (2021)',
      library: 'ARX-2101.10374v2',
      checkedUtc: '2026-12-11',
    },
  },
  exhibits: {
    'panel-1': [
      { paper: 'bcrypt', why: 'Sections 4–5 and Figures 2–3 define Eksblowfish’s initial salted expansion, the repeated key-expansion schedule and bcrypt’s adaptable cost.' },
    ],
    'panel-3': [
      { paper: 'phc', why: 'The survey’s benchmark method shows why timing comparisons belong to a named platform and implementation.' },
      { paper: 'performance', why: 'The benchmark setup and methodology make the hardware, compiler, memory and repetition assumptions explicit.' },
    ],
    'panel-5': [
      { paper: 'argon2', why: 'The abstract and introduction place bcrypt in the memory-hard password-hashing and dedicated-hardware context without turning this lab into a policy ranking.' },
    ],
    challenge: [
      { paper: 'dahash', why: 'The cost model and nonuniform password distributions show why this lab’s uniform 229-word rates must not be generalized to real users.' },
      { paper: 'bcrypt', why: 'Use the original salt and cost construction to distinguish reusable MD5 work from record-specific bcrypt guesses.' },
    ],
  },
  labels: {
    'panel-1': 'Anatomy and key schedule',
    'panel-3': 'Local benchmark',
    'panel-5': 'Password-hashing context',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
