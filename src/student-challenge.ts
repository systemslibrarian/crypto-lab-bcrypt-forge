import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createCrackChallenge, type CrackMode } from './crack-challenge';

/** Hash each dictionary word the way the record was made, while the budget lasts. */
export const DICTIONARY_ATTACK = `async function attack(oracle) {
  const { record, unitsPerGuess, budget, wordlist } = await oracle.info(null);
  let spent = 0;
  for (const word of wordlist) {
    if (spent + unitsPerGuess > budget) break;   // out of compute
    spent += unitsPerGuess;
    if (await oracle.hash(word) === record) return word;
  }
  return wordlist[0];                            // a guess
}`;

const starter = `async function attack(oracle) {
  // await oracle.info(null) → { record, scheme, unitsPerGuess, budget, wordlist }.
  // await oracle.hash(candidate) → the candidate hashed exactly like the record
  // (bcrypt reuses the record's own salt). Each call costs unitsPerGuess of the budget.
  // Return the password.
  const { record, wordlist } = await oracle.info(null);
  return wordlist[0];   // replace with your own search
}`;

const apiHint = 'async function attack(oracle) → the password. await oracle.info(null) → { record, scheme, unitsPerGuess, budget, wordlist }; await oracle.hash(candidate) → hash.';

function exercise(id: string, mode: CrackMode, label: string, description: string, worked: StudentExercise<string>['worked']): StudentExercise<string> {
  return {
    id, label, description, apiHint, starter, worked,
    inputHint: 'Each game stores one password drawn uniformly from the lab’s 229-word common-password list and leaks its record. You get 1,000 work units of hashing: an MD5 costs 1, a bcrypt hash at cost c costs 2^c.',
    metric: { kind: 'forgery' },
    createGame: () => createCrackChallenge(mode),
  };
}

export const crackExercises: readonly StudentExercise<string>[] = [
  exercise('crack-md5', 'md5', 'Unsalted MD5: 1 unit per guess',
    'The fast, unsalted record from Exhibit 6’s first scenario.',
    {
      source: DICTIONARY_ATTACK,
      title: 'Hash the dictionary',
      prediction: 'Success 1. All 229 words cost 229 units, well inside 1,000, and the password is one of them. Unsalted, the same MD5 table works for every record in a breach, so it can be built once in advance.',
      explanation: 'A fast unsalted hash makes the dictionary the whole attack. Salt stops one table from serving every record; cost stops each guess from being cheap.',
    }),
  exercise('crack-bcrypt4', 'bcrypt4', 'bcrypt, cost 4: 16 units per guess',
    'A salted bcrypt record at a deliberately low cost. Every guess must be hashed with this record’s own salt.',
    {
      source: DICTIONARY_ATTACK,
      title: 'The same dictionary, 62 guesses',
      prediction: 'Success 62/229 ≈ 27.1%. The budget buys ⌊1000/16⌋ = 62 bcrypt hashes, so the program covers the first 62 words, and the password is uniform over 229.',
      explanation: 'Each step of the cost factor doubles bcrypt’s work. Here it divides the attacker’s guesses by 16 relative to MD5, at the same compute.',
    }),
  exercise('crack-bcrypt8', 'bcrypt8', 'Control: bcrypt, cost 8: 256 units per guess',
    'The same record type at cost 8, still lower than the cost-10 to cost-12 range common in practice.',
    {
      source: DICTIONARY_ATTACK,
      title: 'The same dictionary, 3 guesses',
      prediction: 'Success 3/229 ≈ 1.3%. The budget buys ⌊1000/256⌋ = 3 hashes.',
      explanation: 'This is the control. The password is still in the dictionary: what changed is only the work per guess. A strong password is what takes it out of the dictionary altogether.',
    }),
];

export function mountCrackChallenge(main: HTMLElement): void {
  const panel = document.createElement('section');
  panel.id = 'attack-challenge';
  panel.setAttribute('aria-label', 'Student Attack Challenge');
  main.append(panel);
  mountStudentWorkspace(panel, {
    exercises: crackExercises,
    heading: 'Attack Challenge: crack a breached record on a budget',
    kicker: 'WRITE, PREDICT, TEST',
    intro: 'Write your own password cracker in JavaScript. Each game leaks one record; your program has 1,000 work units of hashing. Predict how often it recovers the password, then see what salt and bcrypt’s cost factor change.',
    rules: 'Each game draws a password uniformly from the lab’s list. Your program returns a string, confirmed by re-hashing it exactly as the record was made; the shared runner calls the rate a forgery-style success rate. A guess past the budget, an exception or a timeout aborts the batch.',
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run Exhibit 6’s unsalted scenario, then write the dictionary program.',
        'Predict its success on MD5, bcrypt cost 4 and bcrypt cost 8 before running any batch.',
        'Compare each batch with your prediction and its Wilson interval.',
        'Work out how many guesses cost 12 would allow with the same budget.',
      ],
      handIn: 'Submit your program, predictions, exported JSON, batch history and Wilson intervals, and a paragraph on why salt and cost protect against different things.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-bcrypt-forge/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 50,
    maxTrials: 500,
    exportFilename: 'bcrypt-forge-cracking-experiment.json',
  });
}
