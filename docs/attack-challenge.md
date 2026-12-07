# Attack Challenge: crack a breached record on a budget

Worksheet for instructors and students. The challenge is the **Attack Challenge**
section below the exhibits on the live page. It runs in the shared Crypto Lab
student runner (`crypto-lab-hidden-bit`), pinned at a reviewed commit.

## The game

1. Each game draws one password uniformly from this lab's own 229-word
   `COMMON_PASSWORDS` list, stores it, and leaks the record.
2. The program has 1,000 work units of hashing. `hash(candidate)` hashes a
   guess exactly as the record was made; bcrypt uses the record's own salt.
3. One MD5 costs 1 unit. One bcrypt hash at cost c costs 2^c units, which is
   how bcrypt's cost factor scales its work.
4. **It wins by returning the password**, confirmed by re-hashing it exactly
   as the record was made.

| Exercise | Record | Units per guess | Guesses in budget |
|---|---|---|---|
| MD5 | unsalted MD5 | 1 | 1,000 |
| bcrypt 4 | bcrypt, cost 4, random salt | 16 | 62 |
| Control | bcrypt, cost 8, random salt | 256 | 3 |

## Predictions, worked out before the code

The worked program tries the list in order while the budget lasts.

| Exercise | Predicted success |
|---|---|
| MD5 | 1: all 229 words fit in 229 units |
| bcrypt 4 | 62/229 ≈ 27.1% |
| Control (bcrypt 8) | 3/229 ≈ 1.3% |

Salt and cost protect against different things. Salt stops one precomputed
table from serving every record in a breach. Cost makes each guess expensive.
Neither helps a password that is in the dictionary and early in the order.

## How the checker is tested

`src/crack-challenge.test.ts` covers the following:

- **The index.** It is uniform by rejection.
- **The records.** MD5 matches an independent vector, and the bcrypt records
  verify at the stated cost.
- **The hash oracle.** It hashes with the record's own salt, and only the
  password wins.
- **The budget.** Units are charged per guess and enforced, and the failure is
  sticky. Malformed calls are refused with exact messages. No answer is scored
  while a query is outstanding.
- **The worked program.** It meets each boundary exactly: word 62 cracked and
  word 63 not at cost 4; word 3 cracked and word 4 not at cost 8.

`npm run test:student-mutations` applies 10 mutations to the challenger. Each
must be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.
