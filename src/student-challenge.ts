import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createCrackChallenge, type CrackMode } from './crack-challenge';
import { withReading } from './reading';

export const PYTHON_DICTIONARY_ATTACK = `def recover(oracle) -> bytes:
    info = oracle.info(None)
    spent = 0
    for word in info["wordlist"]:
        if spent + info["units_per_guess"] > info["budget"]:
            break
        spent += info["units_per_guess"]
        if oracle.hash(word) == info["record"]:
            return word.encode("utf-8")
    return info["wordlist"][0].encode("utf-8")
`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    info = oracle.info(None)
    # TODO: search within info["budget"] modeled work units.
    candidate = info["wordlist"][0]
    _ = oracle.hash(candidate)
    return candidate.encode("utf-8")
`;

const javascriptShape = `async function attack(oracle) {
  const info = await oracle.info(null);
  return new TextEncoder().encode(info.wordlist[0]);
}`;

const pythonApiHint =
  'def recover(oracle) -> bytes returns 1 to 72 strict UTF-8 bytes. info(None) returns record, scheme, units_per_guess, budget, and wordlist. hash(candidate: str) returns that candidate hashed like the record and charges the declared modeled units.';

function exercise(
  id: string,
  mode: CrackMode,
  label: string,
  description: string,
  prediction: string,
  explanation: string,
): StudentExercise<Uint8Array> {
  return {
    id,
    label,
    description,
    inputHint:
      'Each game samples one password uniformly from the fixed 229-word classroom list and creates a fresh record. The program receives 1,000 modeled work units and must return the recovered password as strict UTF-8 bytes.',
    apiHint: 'async function attack(oracle) returns Uint8Array and may call info(null) and hash(candidate).',
    metric: {
      kind: 'recovery',
      explanation:
        'Recovery success is the fraction of fresh records for which the returned bytes decode strictly and reproduce the record. The Wilson interval describes sampling variation under this lab’s uniform finite distribution.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Recover the password behind a fresh breached record drawn from the declared finite classroom distribution.',
      budget: 'One information call and candidate hashes whose declared modeled charges total at most 1,000 units.',
      predict: prediction,
    }),
    starter: javascriptShape,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: javascriptShape,
      pythonSource: PYTHON_DICTIONARY_ATTACK,
      title: 'Hash the dictionary in order',
      prediction,
      explanation,
    },
    createGame: () => createCrackChallenge(mode),
  };
}

export const crackExercises: readonly StudentExercise<Uint8Array>[] = [
  exercise(
    'crack-md5',
    'md5',
    'Unsalted MD5: 1 modeled unit per guess',
    'The fast unsalted record used by the breach exhibit.',
    'Success exactly 1: all 229 words fit inside the 1,000-unit model.',
    'The finite list is the whole target distribution. An unsalted MD5 table can also be reused across records, but this experiment charges each lookup consistently for comparison.',
  ),
  exercise(
    'crack-bcrypt4',
    'bcrypt4',
    'bcrypt cost 4: 16 modeled units per guess',
    'A fresh salted bcrypt record at a deliberately low cost.',
    'Success exactly 62/229, about 27.1%: the model permits the first 62 words.',
    'Salt forces record-specific work, while the declared cost leaves only 62 candidate hashes in this classroom budget.',
  ),
  exercise(
    'crack-bcrypt8',
    'bcrypt8',
    'Control: bcrypt cost 8, 256 modeled units per guess',
    'The same finite game with a higher work factor.',
    'Success exactly 3/229, about 1.3%: the model permits the first three words.',
    'The password distribution is unchanged. Only the lab’s declared modeled charge per bcrypt candidate changes.',
  ),
];

export function mountCrackChallenge(host: HTMLElement): void {
  const panel = document.createElement('section');
  panel.id = 'challenge';
  panel.className = 'student-workspace';
  panel.setAttribute('role', 'tabpanel');
  panel.setAttribute('aria-labelledby', 'tab-7');
  panel.setAttribute('aria-label', 'Challenge');
  host.append(panel);
  mountStudentWorkspace(panel, {
    exercises: crackExercises,
    kind: 'Recover',
    level: 'Beginner',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python password-recovery program, then measure how salt and bcrypt’s cost change its coverage of a fixed classroom dictionary.',
    intro:
      'A breached password record gives an attacker an offline guessing problem. Here, you search a declared classroom list and the checker confirms your returned password against the actual record. Comparing the same search across the three constructions separates reusable precomputation from per-record salt and modeled work.',
    rules:
      'Every trial samples a fresh uniform list entry and, for bcrypt, a fresh salt. Invalid UTF-8, over-budget calls, an exception, a missing wait or a timeout fails closed. The rates describe only this 229-word distribution and modeled budget, not wall-clock cracking performance.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and private record. Python runs in a dedicated worker with an external deadline; a timeout terminates that worker and a later Run starts clean.',
    traceHint:
      'The transcript records only guess counts and modeled units after scoring. It never exports the sampled password, salt randomness or runtime state.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Derive how many candidates each modeled budget permits before running code.',
        'Run the same ordered search against MD5 and both bcrypt costs.',
        'Compare measured recovery intervals with 1, 62/229 and 3/229.',
        'Explain why these finite rates are not portable wall-clock attack bounds.',
      ],
      handIn:
        'Submit your Python program, predictions, run history and Wilson intervals, plus a short explanation of salt, cost and password-distribution effects.',
      link: {
        href: 'https://github.com/systemslibrarian/crypto-lab-bcrypt-forge/blob/main/docs/attack-challenge.md',
        label: 'Instructor and student worksheet',
      },
    },
    defaultTrials: 50,
    maxTrials: 500,
    pythonKit: { href: 'bcrypt-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'bcrypt-forge-cracking-experiment.json',
  });
}
