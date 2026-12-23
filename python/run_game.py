#!/usr/bin/env python3
"""Run a Python recovery program against fresh Bcrypt Forge games and count the wins.

    python run_game.py starters/recover.py --mode md5
    python run_game.py solutions/dictionary.py --mode bcrypt4 --trials 100
"""

import argparse
import copy
import math
import sys
from pathlib import Path

from labkit import helpers
from oracle import create_game


def load_program(path):
    """Compile the program once. Every game then runs it again from a fresh start."""
    source = Path(path).read_text(encoding="utf-8")
    code = compile(source, str(path), "exec")

    def instantiate():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        program = namespace.get("recover")
        if not callable(program):
            raise SystemExit(f"{path}: define def recover(oracle) -> bytes:")
        return program

    return instantiate


def as_sent(value, depth=0):
    """Copy a value in the way the page sends it: plain Python types and nothing else."""
    if depth > 8:
        raise ValueError("Your result is nested too deeply (more than 8 levels).")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        number = int.__int__(value)
        if abs(number) > 2**53 - 1:
            raise ValueError(f"The number {number} is too large to send; send bytes instead.")
        return number
    if isinstance(value, float):
        number = float.__float__(value)
        if not math.isfinite(number):
            raise ValueError("Numbers sent to the lab must be finite.")
        return number
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(memoryview(value))
    if isinstance(value, (list, tuple)):
        kind = tuple if isinstance(value, tuple) else list
        return kind(as_sent(item, depth + 1) for item in kind.__iter__(value))
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in dict.keys(value)):
            raise TypeError("Dictionary keys must be plain strings.")
        return {str.__str__(key): as_sent(item, depth + 1) for key, item in dict.items(value)}
    raise TypeError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, str, list or dict.")


def open_oracle(game):
    """Return the `oracle` that your program receives, and the list of errors it causes.

    As on the page, `oracle` has the methods info and hash and nothing else, it cannot be
    changed, and the first broken rule ends the game, even when your program catches the error.
    Arguments arrive as on the page: no argument as [], one as itself, several as a list.
    """
    names = ("info", "hash")
    errors = []

    class Oracle:
        __slots__ = ()

        def __getattr__(self, name):
            raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(names)}.")

        def __setattr__(self, name, value):
            raise AttributeError("The oracle is read-only.")

        def __dir__(self):
            return list(names)

        def __repr__(self):
            return f"<oracle: {', '.join(names)}>"

    def add(name):
        method = getattr(game, name)

        def call(*arguments):
            if not errors:
                try:
                    argument = arguments[0] if len(arguments) == 1 else list(arguments)
                    return copy.deepcopy(method(as_sent(argument)))
                except Exception as error:
                    errors.append(error)
            raise errors[0]

        call.__name__, call.__doc__ = name, method.__doc__
        setattr(Oracle, name, staticmethod(call))

    for name in names:
        add(name)
    return Oracle(), errors


def play(program, mode):
    """Play one fresh game and return True for a win."""
    game = create_game(mode)
    judge = game.finish
    oracle, errors = open_oracle(game)
    del game
    try:
        answer = program(oracle)
    except SystemExit:
        raise RuntimeError("your program called exit(): return an answer instead") from None
    if errors:
        raise errors[0]
    return bool(judge(as_sent(answer)))


def wilson(successes, trials):
    z = 1.959963984540054
    rate = successes / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program")
    parser.add_argument("--mode", choices=("md5", "bcrypt4", "bcrypt8"), default="md5")
    parser.add_argument("--trials", type=int, default=50)
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 10000:
        raise SystemExit("--trials must be between 1 and 10000")
    instantiate = load_program(args.program)
    wins = 0
    for _ in range(args.trials):
        wins += int(play(instantiate(), args.mode))
    low, high = wilson(wins, args.trials)
    rate = wins / args.trials
    print(f"{wins}/{args.trials} passwords recovered; success {rate:.4f}")
    print(f"Wilson 95% success interval {low:.4f} to {high:.4f}")
    print("Each game used a new random word from the list, and a new salt for bcrypt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
