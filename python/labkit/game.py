"""Native mirror of the Bcrypt Forge recovery games.

The game keeps only the stolen record. The password itself is never stored on the
game object: finish() checks an answer by hashing it again, as the page does.
"""

import hashlib
from os import urandom as _urandom

import bcrypt

from .words import WORDS

BUDGET = 1000
UNITS = {"md5": 1, "bcrypt4": 16, "bcrypt8": 256}
COST = {"bcrypt4": 4, "bcrypt8": 8}
CANDIDATE_MESSAGE = "hash expects a string of 1 to 72 UTF-8 bytes."
BUDGET_MESSAGE = f"This guess would exceed the budget of {BUDGET} modeled work units."


class GameError(Exception):
    """A fail-closed contract violation."""


def _candidate_bytes(candidate):
    """The UTF-8 bytes of a valid candidate, or None (wrong type, lone surrogate, wrong length)."""
    if not isinstance(candidate, str):
        return None
    try:
        raw = candidate.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return raw if 1 <= len(raw) <= 72 else None


def hash_like(mode, record, candidate):
    raw = _candidate_bytes(candidate)
    if raw is None:
        raise GameError(CANDIDATE_MESSAGE)
    if mode == "md5":
        return hashlib.md5(raw, usedforsecurity=False).hexdigest()
    return bcrypt.hashpw(raw, record[:29].encode("ascii")).decode("ascii")


def fixture_hash(case):
    return hash_like(case["mode"], case["record"], case["candidate"])


def draw_index(size, random_bytes=_urandom):
    """A uniform index into the list, by rejection from two random bytes (as on the page)."""
    limit = (65536 // size) * size
    while True:
        pair = random_bytes(2)
        value = (pair[0] << 8) | pair[1]
        if value < limit:
            return value % size


def make_record(mode, password):
    raw = password.encode("utf-8")
    if mode == "md5":
        return hashlib.md5(raw, usedforsecurity=False).hexdigest()
    return bcrypt.hashpw(raw, bcrypt.gensalt(rounds=COST[mode])).decode("ascii")


class CrackGame:
    """One game. Its only public methods are info, hash and finish."""

    def __init__(self, mode="md5", index=None, record=None):
        if mode not in UNITS:
            raise GameError("Unknown construction.")
        if index is None:
            index = draw_index(len(WORDS))
        if type(index) is not int or not 0 <= index < len(WORDS):
            raise GameError("Fixture index is outside the wordlist.")
        self.mode = mode
        # The password stays a local name; only its record is kept.
        self._record = make_record(mode, WORDS[index]) if record is None else record
        self._spent = 0
        self._guesses = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")

    def info(self, arg):
        """Free: the record, scheme, units per guess, budget and the 229-word list."""
        self._open()
        if arg is not None:
            self._fail(GameError("Call info(None)."))
        return {
            "record": self._record,
            "scheme": "MD5, unsalted" if self.mode == "md5" else f"bcrypt, cost {COST[self.mode]}",
            "units_per_guess": UNITS[self.mode],
            "budget": BUDGET,
            "wordlist": list(WORDS),
        }

    def hash(self, candidate):
        """Hash one candidate exactly like the record; uses units_per_guess work units."""
        self._open()
        try:
            # Same order as the page: the candidate first, then the budget.
            if _candidate_bytes(candidate) is None:
                raise GameError(CANDIDATE_MESSAGE)
            if self._spent + UNITS[self.mode] > BUDGET:
                raise GameError(BUDGET_MESSAGE)
            self._spent += UNITS[self.mode]
            self._guesses += 1
            return hash_like(self.mode, self._record, candidate)
        except Exception as error:
            self._fail(error)

    def finish(self, answer):
        self._open()
        if type(answer) is not bytes:
            self._fail(GameError("Return the password as bytes."))
        if not 1 <= len(answer) <= 72:
            self._fail(GameError("Return the password as 1 to 72 UTF-8 bytes."))
        try:
            answer.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            self._fail(GameError("Return the password as valid UTF-8 bytes."))
        self._closed = True
        if self.mode == "md5":
            return hashlib.md5(answer, usedforsecurity=False).hexdigest() == self._record
        return bcrypt.checkpw(answer, self._record.encode("ascii"))
