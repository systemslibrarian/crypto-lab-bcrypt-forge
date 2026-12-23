# Bcrypt Forge Challenge kit

This kit runs the same three password-recovery games as the Challenge tab of the
page, on your own computer. You need Python 3.11 or newer and the `bcrypt`
package (the kit's games use it to make and check bcrypt records).

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python run_game.py starters/recover.py --mode md5
python run_game.py solutions/dictionary.py --mode md5 --trials 50
python run_game.py solutions/dictionary.py --mode bcrypt4 --trials 100
python run_game.py solutions/dictionary.py --mode bcrypt8 --trials 100
python -m unittest discover -s tests -v
```

`--mode` chooses the construction: `md5` (unsalted MD5), `bcrypt4` (bcrypt
cost 4) or `bcrypt8` (bcrypt cost 8). `--trials` is the number of games
(default 50).

## The game

Each game picks one password at random from a fixed list of 229 common
passwords (every word has the same chance) and stores it as a new record. A
bcrypt record also gets a new random salt. Your program must find the password.

Write `def recover(oracle) -> bytes:` and return the password as 1 to 72 UTF-8
bytes, for example `b"dragon"`. You win a game when your answer, hashed again,
gives exactly the record.

`oracle` has two methods and nothing else:

- `oracle.info(None)` is free. It returns a dict with `record` (the stolen
  record), `scheme` (for example `"bcrypt, cost 4"`), `units_per_guess`,
  `budget` (1000) and `wordlist` (the 229 words, in a fixed order).
- `oracle.hash(word)` takes one `str` of 1 to 72 UTF-8 bytes and returns it
  hashed exactly like the record (same salt, same cost). Each call uses
  `units_per_guess` work units: 1 for MD5, 16 for bcrypt cost 4 and 256 for
  bcrypt cost 8. All calls together may use at most 1,000 units.

The work units stand for the attacker's computing time. The budget counts only
`oracle.hash` calls, so do all your hashing there. If your program hashes words
by itself (for example with the `bcrypt` package that this kit installs), it
steps outside this model, and its rate no longer measures the budget.

A game ends with an error, never a win, if a call would go over the budget, a
call or the answer has the wrong type or length, your program raises an
exception, or one game takes more than 4 seconds of your program's own time (the
game's own hashing is not counted). The first broken rule ends the game, even
when your program catches the error. As on the page, an error stops the whole
run and gives no success rate.

As on the page, your program runs in its own Python process and reaches the
game only through `oracle`. The game, its record check and its budget stay in
the process of `run_game.py`.

## Predict before you run

Work out your prediction first, as the page asks: how many `oracle.hash` calls
fit in 1,000 units at 1, 16 and 256 units per call, and what share of the 229
words is that? Then run the same program on all three constructions and compare
the measured rate with your prediction. The worked program and its expected
rates are under "Show solution" in the Challenge tab of the page.

The rate in one batch of games varies around the expected value. The expected
values describe only this list of equally likely words and this budget, not real
cracking speed.

## What is in the kit

- `starters/recover.py`: the starting program from the page.
- `solutions/dictionary.py`: the worked program, with comments.
- `run_game.py`: runs your program in a separate Python process, plays fresh
  games and prints the success rate with its 95% Wilson interval.
- `oracle.py` and `labkit/`: the games, the word list and the byte helpers.
- `fixtures/vectors.json`: hash values that the page's tests and the kit's
  tests both reproduce.
- `tests/test_kit.py`: the kit's own tests.
