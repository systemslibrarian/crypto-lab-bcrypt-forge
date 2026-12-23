import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game
from labkit.game import CrackGame, GameError, draw_index, fixture_hash
from labkit.words import WORDS
from solutions.dictionary import recover


def program(source):
    """Compile a small recovery program the way run_game.py does."""
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as handle:
        handle.write(source)
    try:
        return run_game.load_program(handle.name)
    finally:
        Path(handle.name).unlink()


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


    def test_budget_allows_exactly_the_guesses_that_fit_and_info_is_free(self):
        game = CrackGame("md5", index=0)
        for number in range(1000):
            game.hash("x")
            if number % 250 == 0:
                game.info(None)
        with self.assertRaisesRegex(GameError, "exceed the budget of 1000 modeled work units"):
            game.hash("x")
        cost4 = CrackGame("bcrypt4", index=0)
        for _ in range(62):
            cost4.hash("x")
        with self.assertRaisesRegex(GameError, "exceed the budget"):
            cost4.hash("x")

    def test_candidate_is_checked_before_the_budget_as_on_the_page(self):
        game = CrackGame("bcrypt8", index=0)
        for _ in range(3):
            game.hash("x")
        with self.assertRaisesRegex(GameError, "hash expects a string of 1 to 72 UTF-8 bytes"):
            game.hash("")
        for candidate in ("\ud800", "", "é" * 37, b"123456", ["123456"], None):
            with self.assertRaisesRegex(GameError, "hash expects a string of 1 to 72 UTF-8 bytes"):
                CrackGame("md5", index=0).hash(candidate)

    def test_info_discloses_only_the_record_scheme_charge_budget_and_list(self):
        for mode, scheme, units in (("md5", "MD5, unsalted", 1), ("bcrypt4", "bcrypt, cost 4", 16), ("bcrypt8", "bcrypt, cost 8", 256)):
            info = CrackGame(mode, index=9).info(None)
            self.assertEqual(sorted(info), ["budget", "record", "scheme", "units_per_guess", "wordlist"])
            self.assertEqual((info["scheme"], info["units_per_guess"], info["budget"]), (scheme, units, 1000))
            self.assertEqual(info["wordlist"], list(WORDS))
            self.assertNotIn("dragon", json.dumps({**info, "wordlist": []}))

    def test_game_object_keeps_the_record_but_never_the_password(self):
        game = CrackGame("bcrypt4", index=9)
        stored = json.dumps({key: value for key, value in vars(game).items() if isinstance(value, (str, int))})
        self.assertNotIn("dragon", stored)
        self.assertTrue(game.finish(b"dragon"))

    def test_byte_order_mark_answer_loses_instead_of_failing(self):
        self.assertFalse(CrackGame("md5", index=0).finish(b"\xef\xbb\xbf123456"))

    def test_draw_index_is_uniform_by_rejection_and_games_are_fresh(self):
        limit = (65536 // 229) * 229
        script = [bytes([limit >> 8, limit & 0xFF]), bytes([0, 7])]
        self.assertEqual(draw_index(229, lambda n: script.pop(0)), 7)
        records = {CrackGame("md5").info(None)["record"] for _ in range(40)}
        # 40 uniform draws from 229 words give about 37 different words.
        self.assertGreater(len(records), 20)

    def test_starter_and_solution_through_the_runner(self):
        starter = program((ROOT / "starters" / "recover.py").read_text(encoding="utf-8"))
        solution = program((ROOT / "solutions" / "dictionary.py").read_text(encoding="utf-8"))
        self.assertTrue(all(run_game.play(solution(), "md5") for _ in range(5)))
        with contextlib.redirect_stdout(io.StringIO()):
            wins = sum(run_game.play(starter(), "md5") for _ in range(60))
        self.assertLessEqual(wins, 4)  # chance 1/229 per game

    def test_oracle_offers_only_info_and_hash_and_is_read_only(self):
        cheats = {
            "return oracle.password.encode()": "no method 'password'",
            "oracle.spent = 0\n    return b'x'": "read-only",
            "oracle.finish = lambda answer: True\n    return b'x'": "read-only",
            "return oracle.info()": "Call info\\(None\\)",
            "oracle.hash('123456', 'password')\n    return b'x'": "hash expects a string",
        }
        for body, message in cheats.items():
            start = program(f"def recover(oracle) -> bytes:\n    {body}\n")
            with self.assertRaisesRegex(Exception, message):
                run_game.play(start(), "md5")
        self.assertEqual(dir(run_game.open_oracle(CrackGame("md5", index=0))[0]), ["hash", "info"])

    def test_a_caught_refusal_still_ends_the_game(self):
        start = program(
            "def recover(oracle) -> bytes:\n"
            "    info = oracle.info(None)\n"
            "    for word in info['wordlist']:\n"
            "        try:\n"
            "            if oracle.hash(word) == info['record']:\n"
            "                return word.encode()\n"
            "        except Exception:\n"
            "            pass\n"
            "    return b'123456'\n"
        )
        with self.assertRaisesRegex(GameError, "exceed the budget"):
            run_game.play(start(), "bcrypt8")

    def test_a_caught_wire_error_ends_the_game_before_the_game_sees_it(self):
        start = program(
            "import hashlib\n"
            "def recover(oracle) -> bytes:\n"
            "    info = oracle.info(None)\n"
            "    try:\n"
            "        oracle.hash(2 ** 60)\n"
            "    except Exception:\n"
            "        pass\n"
            "    for word in info['wordlist']:\n"
            "        if hashlib.md5(word.encode()).hexdigest() == info['record']:\n"
            "            return word.encode()\n"
        )
        with self.assertRaisesRegex(ValueError, "too large to send"):
            run_game.play(start(), "md5")

    def test_searching_the_game_and_patching_randomness_do_not_win(self):
        start = program(
            "import os, secrets\n"
            "def recover(oracle) -> bytes:\n"
            "    secrets.randbelow = lambda n: 0\n"
            "    os.urandom = lambda n: bytes(n)\n"
            "    words = oracle.info(None)['wordlist']\n"
            "    for cell in oracle.info.__closure__ or ():\n"
            "        game = getattr(cell.cell_contents, '__self__', None)\n"
            "        for value in vars(game).values() if game is not None else ():\n"
            "            if isinstance(value, str) and value in words:\n"
            "                return value.encode()\n"
            "    return b'123456'\n"
        )
        import os
        import secrets
        saved = os.urandom, secrets.randbelow
        try:
            wins = sum(run_game.play(start(), "md5") for _ in range(40))
        finally:
            os.urandom, secrets.randbelow = saved
        self.assertLessEqual(wins, 4)  # only the chance rate of b"123456", 1/229 per game

    def test_run_game_as_a_command(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "run_game.py"), str(ROOT / "solutions" / "dictionary.py"), "--mode", "md5", "--trials", "3"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3/3 passwords recovered", result.stdout)


if __name__ == "__main__":
    unittest.main()
