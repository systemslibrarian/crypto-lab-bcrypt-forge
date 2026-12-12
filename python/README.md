# Bcrypt Forge Challenge kit

Python 3.11+ mirrors the browser’s three breached-record games. Install the
single bcrypt dependency, then run the named program:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python run_game.py solutions/dictionary.py --mode md5 --trials 50
python run_game.py solutions/dictionary.py --mode bcrypt4 --trials 100
python run_game.py solutions/dictionary.py --mode bcrypt8 --trials 100
python -m unittest discover -s tests -v
```

Define `def recover(oracle) -> bytes:` and return 1–72 strict UTF-8 bytes.
`info(None)` returns the record, scheme, ordered 229-word list, modeled budget
and charge per candidate. `hash(candidate)` hashes one string exactly like that
record and fails closed if the modeled 1,000-unit budget would be exceeded.

The fixed classroom predictions are 1, 62/229 and 3/229. They describe uniform
coverage of this list under the declared modeled charges; they are not portable
wall-clock cracking bounds.
