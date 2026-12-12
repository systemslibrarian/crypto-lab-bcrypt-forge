"""Native mirror of the Bcrypt Forge recovery games."""

import hashlib
import secrets

import bcrypt

from .words import WORDS

BUDGET = 1000
UNITS = {"md5": 1, "bcrypt4": 16, "bcrypt8": 256}
COST = {"bcrypt4": 4, "bcrypt8": 8}


class GameError(Exception):
    """A fail-closed contract violation."""


def hash_like(mode, record, candidate):
    raw = candidate.encode("utf-8")
    if not 1 <= len(raw) <= 72:
        raise GameError("hash expects a string of 1 to 72 UTF-8 bytes.")
    if mode == "md5":
        return hashlib.md5(raw, usedforsecurity=False).hexdigest()
    return bcrypt.hashpw(raw, record[:29].encode("ascii")).decode("ascii")


def fixture_hash(case):
    return hash_like(case["mode"], case["record"], case["candidate"])


class CrackGame:
    def __init__(self, mode="md5", index=None, record=None):
        if mode not in UNITS:
            raise GameError("Unknown construction.")
        self.mode = mode
        self.index = secrets.randbelow(len(WORDS)) if index is None else index
        if type(self.index) is not int or not 0 <= self.index < len(WORDS):
            raise GameError("Fixture index is outside the wordlist.")
        self.password = WORDS[self.index]
        if record is None:
            if mode == "md5":
                record = hashlib.md5(self.password.encode(), usedforsecurity=False).hexdigest()
            else:
                record = bcrypt.hashpw(self.password.encode(), bcrypt.gensalt(rounds=COST[mode])).decode("ascii")
        self.record = record
        self.spent = 0
        self.guesses = 0
        self.closed = False
        self.failure = None

    def _fail(self, error):
        if self.failure is None:
            self.failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self.failure

    def _open(self):
        if self.failure is not None:
            raise self.failure
        if self.closed:
            raise GameError("This game is already closed.")

    def info(self, arg):
        self._open()
        if arg is not None:
            self._fail(GameError("Call info(None)."))
        return {
            "record": self.record,
            "scheme": "MD5, unsalted" if self.mode == "md5" else f"bcrypt, cost {COST[self.mode]}",
            "units_per_guess": UNITS[self.mode],
            "budget": BUDGET,
            "wordlist": list(WORDS),
        }

    def hash(self, candidate):
        self._open()
        try:
            if not isinstance(candidate, str):
                raise GameError("hash expects a string of 1 to 72 UTF-8 bytes.")
            if self.spent + UNITS[self.mode] > BUDGET:
                raise GameError("This guess would exceed the budget of 1000 modeled work units.")
            self.spent += UNITS[self.mode]
            self.guesses += 1
            return hash_like(self.mode, self.record, candidate)
        except Exception as error:
            self._fail(error)

    def finish(self, answer):
        self._open()
        if type(answer) is not bytes:
            self._fail(GameError("Return the password as bytes."))
        if not 1 <= len(answer) <= 72:
            self._fail(GameError("Return the password as 1 to 72 UTF-8 bytes."))
        try:
            guess = answer.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            self._fail(GameError("Return the password as valid UTF-8 bytes."))
        self.closed = True
        if self.mode == "md5":
            return hashlib.md5(answer, usedforsecurity=False).hexdigest() == self.record
        return bcrypt.checkpw(answer, self.record.encode("ascii"))
