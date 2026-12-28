import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createCrackChallenge, UNITS, type CrackMode } from './crack-challenge';
import { withReading } from './reading';

export const PYTHON_DICTIONARY_ATTACK = `def recover(oracle) -> bytes:
    info = oracle.info(None)
    spent = 0
    # All words are equally likely, so try them in list order.
    for word in info["wordlist"]:
        # Stop before a guess that would go over the budget.
        if spent + info["units_per_guess"] > info["budget"]:
            break
        spent += info["units_per_guess"]
        # Same salt and cost as the record: a match is the password.
        if oracle.hash(word) == info["record"]:
            return word.encode("utf-8")
    # The budget is used up: the first word is now only a guess.
    return info["wordlist"][0].encode("utf-8")
`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    info = oracle.info(None)          # free: a dict with the facts of this game
    record = info["record"]           # the stolen record that your answer must match
    words = info["wordlist"]          # 229 common passwords; the password is one of them
    cost = info["units_per_guess"]    # work units that one oracle.hash call uses
    budget = info["budget"]           # 1000 work units for the whole game
    print(info["scheme"], record, cost, budget)

    # oracle.hash(word) hashes one word exactly like the record (same salt, same cost).
    # A call that would go over the budget ends the game with an error.
    # TODO: use oracle.hash to find the word that gives the record, within the budget.

    guess = words[0]
    return guess.encode("utf-8")      # your answer: the password as UTF-8 bytes
`;

const javascriptShape = `async function attack(oracle) {
  const info = await oracle.info(null);
  return new TextEncoder().encode(info.wordlist[0]);
}`;

const pythonApiHint =
  'def recover(oracle) -> bytes: return the password as 1 to 72 UTF-8 bytes. oracle.info(None) is free and returns a dict with record, scheme, units_per_guess, budget and wordlist. oracle.hash(word) takes one str, returns it hashed exactly like the record (same salt, same cost) and uses units_per_guess work units.';

function exercise(
  id: string,
  mode: CrackMode,
  label: string,
  description: string,
  units: number,
  prediction: string,
  explanation: string,
): StudentExercise<Uint8Array> {
  return {
    id,
    label,
    description,
    inputHint:
      'Each game picks one password at random from a fixed list of 229 common passwords (every word has the same chance) and stores it as a new record. Your program has a budget of 1,000 work units and must return the password as UTF-8 bytes, for example b"dragon".',
    apiHint: 'async function attack(oracle) returns Uint8Array and may call info(null) and hash(candidate).',
    metric: {
      kind: 'recovery',
      explanation:
        'Success rate: the share of games in which your answer, hashed again, gives exactly the stolen record. The Wilson interval shows how far this estimate can move by chance with this many games. It describes only this lab’s list of 229 equally likely words.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Find the password behind one new stolen record. The password is one of the 229 words in the list, picked at random.',
      budget: `oracle.info(None) is free. Each oracle.hash call uses ${units} work unit${units === 1 ? '' : 's'}, and all calls together may use at most 1,000. A call that would go over the budget ends the game with an error.`,
      predict: `How many words can you hash with 1,000 work units at ${units} unit${units === 1 ? '' : 's'} each? What share of the 229 words is that?`,
    }),
    starter: javascriptShape,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: javascriptShape,
      pythonSource: PYTHON_DICTIONARY_ATTACK,
      title: 'Hash the word list in order until the budget runs out',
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
    'Unsalted MD5',
    'One guess uses 1 work unit. This is the fast, unsalted hash from Scenario B of the Attack Demo tab: the record is the MD5 hash of the password, written as 32 hexadecimal characters.',
    UNITS.md5,
    'Success rate 1 (100%): all 229 words fit in 1,000 units, so the program always finds the password.',
    'MD5 is fast and has no salt, so the record is simply the hash of the password: hash every word in the list and compare. Without a salt, one table of word hashes would also work for every user at once. This game still charges each guess, so that the three constructions can be compared.',
  ),
  exercise(
    'crack-bcrypt4',
    'bcrypt4',
    'bcrypt cost 4',
    'One guess uses 16 work units. The record is a bcrypt hash with a new random salt and a deliberately low cost, as in Scenario C of the Attack Demo tab.',
    UNITS.bcrypt4,
    'Expected success rate 62/229, about 27.1%: 1,000 units pay for 62 guesses at 16 units each. The rate in one batch of games varies around this value.',
    'bcrypt mixes a random salt into every record, so a guess must be hashed again for each record, and the cost makes every hash slower. Here one guess costs 16 units, so the budget pays only for the first 62 words of the list.',
  ),
  exercise(
    'crack-bcrypt8',
    'bcrypt8',
    'bcrypt cost 8',
    'One guess uses 256 work units. This is the same game with cost 8: one bcrypt hash at cost 8 does 16 times the work of cost 4.',
    UNITS.bcrypt8,
    'Expected success rate 3/229, about 1.3%: 1,000 units pay for only 3 guesses at 256 units each. The rate in one batch of games varies around this value.',
    'The word list and the program are the same as for cost 4. Raising the cost from 4 to 8 makes every bcrypt hash do 16 times more work, so the same budget now pays for only 3 guesses. This is why the cost is raised as computers get faster.',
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
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python program that finds the password behind a stolen password record. Then measure how the bcrypt cost changes how much of a fixed word list you can try with the same budget.',
    intro:
      'When a password database is stolen, an attacker can guess offline: hash a guess and compare it with the stolen record. In each game you get one stolen record and a list of 229 common passwords, and the page checks your answer by hashing it again. Every guess costs work units, which stand for the attacker’s computing time: 1 unit for MD5, 16 for bcrypt cost 4 and 256 for bcrypt cost 8, from a budget of 1,000.',
    rules:
      'Each game picks one of the 229 words at random, every word with the same chance, and makes a new record. A bcrypt record also gets a new random salt. The budget counts only oracle.hash calls, so do all your hashing there: a program that computes hashes by itself steps outside this model, and its rate no longer measures the budget. A game ends with an error, never a win, if a call would go over the budget, a call or the answer has the wrong type or length, your program raises an exception, or one game runs longer than 4 seconds. The rates describe only this word list and this budget, not real cracking speed.',
    runtimeHint:
      'Each game runs your program again from the start, with a new record. Python runs in a separate worker. If one game runs longer than 4 seconds, the worker is stopped, and the next run starts a new one.',
    traceHint:
      'The game record shows only how many guesses your program made and how many work units it used. It never shows the password.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run any code, work out how many guesses 1,000 units pay for at 1, 16 and 256 units per guess.',
        'Run the same program on all three constructions, with at least 100 games each.',
        'Compare each measured rate and its Wilson interval with your prediction from step 1.',
        'Explain why a salt makes each bcrypt guess useful for one record only, and why the cost changes the number of guesses.',
        'Discuss why real passwords are not equally likely, and why these rates are not real cracking times.',
      ],
      handIn:
        'Your Python program, your predictions, the success rate and Wilson interval for each construction, and a short explanation of what the salt and the cost change.',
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
