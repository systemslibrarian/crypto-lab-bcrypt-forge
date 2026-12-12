import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import CrackGame, GameError, fixture_hash
from labkit.words import WORDS
from solutions.dictionary import recover


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_hash(case), case["candidateRecord"])

    def test_contract_and_sticky_failures(self):
        game = CrackGame("md5", index=0)
        with self.assertRaisesRegex(GameError, "Call info"):
            game.info(1)
        with self.assertRaisesRegex(GameError, "Call info"):
            game.hash("123456")
        for answer in ("123456", bytearray(b"123456"), b"", b"x" * 73, b"\xff"):
            invalid = CrackGame("md5", index=0)
            with self.assertRaises(GameError):
                invalid.finish(answer)

    def test_named_search_has_the_exact_finite_boundaries(self):
        self.assertEqual(len(WORDS), 229)
        for mode, last_win, first_loss in (("md5", 228, None), ("bcrypt4", 61, 62), ("bcrypt8", 2, 3)):
            winning = CrackGame(mode, index=last_win)
            self.assertTrue(winning.finish(recover(winning)))
            if first_loss is not None:
                game = CrackGame(mode, index=first_loss)
                self.assertFalse(game.finish(recover(game)))

    def test_over_budget_calls_fail_closed(self):
        game = CrackGame("bcrypt8", index=0)
        for _ in range(3):
            game.hash("x")
        with self.assertRaisesRegex(GameError, "exceed the budget"):
            game.hash("x")
        with self.assertRaisesRegex(GameError, "exceed the budget"):
            game.info(None)


if __name__ == "__main__":
    unittest.main()
