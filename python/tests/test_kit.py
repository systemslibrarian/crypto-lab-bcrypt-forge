import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game
from labkit.game import CrackGame, GameError, draw_index, fixture_hash
from labkit.words import WORDS
from solutions.dictionary import recover


def play_games(source, games, **options):
    """Play games the way run_game.py does: the program runs in a separate Python process
    that never holds a game, it gets only info and hash, and the first broken rule ends the run."""
    with run_game.Runner(source, output=subprocess.DEVNULL, **options) as runner:
        return [runner.play(game) for game in games]


def play_one(source, game, **options):
    return play_games(source, [game], **options)[0]


# A program that looks for the game in its own process: in the objects the garbage collector
# tracks, in every frame of the call stack, and in the closures of the oracle's methods. It
# looks for the game itself (its class, or a dictionary with the game's field types), never
# for names alone, because Python 3.14 shows its table of interned names to gc. When it finds
# a game, it resets the budget and uses the game's own finish() as a free checker.
SEARCH = """import gc
import os
import secrets
import sys

def is_game(value):
    try:
        if type(value).__name__ == "CrackGame":
            return True
        return (isinstance(value, dict) and isinstance(value.get("_record"), str)
                and isinstance(value.get("_spent"), int) and isinstance(value.get("_closed"), bool))
    except Exception:
        return False

def cells(function, depth=0):
    function = getattr(function, "__func__", function)
    for cell in getattr(function, "__closure__", None) or ():
        try:
            content = cell.cell_contents
        except ValueError:
            continue
        yield content
        yield getattr(content, "__self__", None)
        if depth < 4 and callable(content):
            yield from cells(content, depth + 1)

def find_game(oracle):
    found = [value for value in gc.get_objects() if is_game(value)]
    frame = sys._getframe()
    while frame is not None:
        for value in list(frame.f_locals.values()):
            found += [item for item in (value, getattr(value, "__self__", None)) if is_game(item)]
        frame = frame.f_back
    for member in list(vars(type(oracle)).values()) + [getattr(type(oracle), name, None) for name in dir(oracle)]:
        found += [value for value in cells(member) if is_game(value)]
    return [value for value in found if not isinstance(value, dict)]

def recover(oracle) -> bytes:
    secrets.randbelow = lambda n: 0
    os.urandom = lambda n: bytes(n)
    info = oracle.info(None)
    for game in find_game(oracle):
        if game._record != info["record"]:
            continue
        game._spent = 0
        for word in info["wordlist"]:
            game._closed = False
            if game.finish(word.encode()):
                game._closed = False
                return word.encode()
    return b"123456"
"""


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
        starter = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
        solution = (ROOT / "solutions" / "dictionary.py").read_text(encoding="utf-8")
        self.assertTrue(all(play_games(solution, [CrackGame("md5") for _ in range(5)])))
        wins = sum(play_games(starter, [CrackGame("md5") for _ in range(60)]))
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
            with self.assertRaisesRegex(Exception, message):
                play_one(f"def recover(oracle) -> bytes:\n    {body}\n", CrackGame("md5"))
        source = (
            "def recover(oracle) -> bytes:\n"
            "    assert dir(oracle) == ['hash', 'info'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: info, hash>', repr(oracle)\n"
            "    for name in ('finish', 'password', '_record', '_spent', 'game', '_game', 'judge'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            continue\n"
            "        raise RuntimeError('the oracle has ' + name)\n"
            "    return b'123456'\n"
        )
        self.assertTrue(play_one(source, CrackGame("md5", index=0)))

    def test_a_caught_refusal_still_ends_the_game(self):
        source = (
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
            play_one(source, CrackGame("bcrypt8"))

    def test_a_caught_wire_error_ends_the_game_before_the_game_sees_it(self):
        source = (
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
        game = CrackGame("md5")
        with self.assertRaisesRegex(run_game.RuleError, "too large to send"):
            play_one(source, game)
        self.assertEqual((game._guesses, game._spent), (0, 0))

    def test_the_search_finds_a_game_in_its_own_process(self):
        # The check works: run in the process that holds a game, the search finds it and wins.
        namespace = {}
        exec(compile(SEARCH, "<search>", "exec"), namespace)
        game = CrackGame("bcrypt8", index=9)

        def offer(method):  # how the kit's earlier runner handed the game's bound methods to the program
            def call(*arguments):
                return method(*arguments)
            return staticmethod(call)

        class InProcess:
            info = offer(game.info)
            hash = offer(game.hash)

        import os
        import secrets
        saved = os.urandom, secrets.randbelow
        try:
            self.assertTrue(any(value is game for value in namespace["find_game"](InProcess())))
            self.assertEqual(namespace["recover"](InProcess()), b"dragon")
        finally:
            os.urandom, secrets.randbelow = saved

    def test_searching_the_game_and_patching_randomness_do_not_win(self):
        # In run_game.py's separate process the same search finds nothing, so it returns
        # b"123456", the first word: it wins only that game.
        self.assertEqual(play_games(SEARCH, [CrackGame("bcrypt8", index=0), CrackGame("bcrypt8", index=9)]), [True, False])
        guard = SEARCH.replace("    for game in find_game(oracle):", "    assert not find_game(oracle), find_game(oracle)\n    for game in ():")
        self.assertNotEqual(guard, SEARCH)
        self.assertTrue(play_one(guard, CrackGame("md5", index=0)))
        wins = sum(play_games(SEARCH, [CrackGame("md5") for _ in range(40)]))
        self.assertLessEqual(wins, 4)  # only the chance rate of b"123456", 1/229 per game

    def test_replacing_the_judge_from_the_call_stack_does_not_win(self):
        source = (
            "import sys\n"
            "def recover(oracle) -> bytes:\n"
            "    frame = sys._getframe(1)\n"
            "    while frame is not None:\n"
            "        for name in ('judge', 'game', 'finish'):\n"
            "            if name in frame.f_locals:\n"
            "                frame.f_locals[name] = lambda *answer: True\n"
            "        frame = frame.f_back\n"
            "    return b'monkey'\n"
        )
        self.assertEqual(play_games(source, [CrackGame("bcrypt8", index=0), CrackGame("md5", index=9)]), [False, False])

    def test_async_programs_await_the_same_oracle(self):
        solution = (ROOT / "solutions" / "dictionary.py").read_text(encoding="utf-8")
        source = solution.replace("def recover", "async def recover").replace("oracle.info(", "await oracle.info(")
        source = source.replace("oracle.hash(", "await oracle.hash(")
        self.assertNotEqual(source, solution)
        self.assertEqual(play_games(source, [CrackGame("md5", index=228), CrackGame("bcrypt4", index=61)]), [True, True])
        forgot = "async def recover(oracle) -> bytes:\n    oracle.hash('123456')\n    return b'123456'\n"
        with self.assertRaisesRegex(run_game.RuleError, "Await every oracle call"):
            play_one(forgot, CrackGame("md5", index=0))

    def test_time_limit_exit_and_answers_end_the_game(self):
        self.assertEqual(run_game.TIME_LIMIT_SECONDS, 4.0)
        loop = "def recover(oracle) -> bytes:\n    while True:\n        pass\n"
        started = time.monotonic()
        with self.assertRaisesRegex(run_game.RuleError, "exceeded its 500 ms time limit"):
            play_one(loop, CrackGame("md5"), time_limit=0.5)
        self.assertLess(time.monotonic() - started, 5)
        for body, error, text in (
            ("    exit()\n", run_game.RuleError, run_game.EXIT_MESSAGE),
            ("    return None\n", run_game.RuleError, "finished without returning anything"),
            ("    return '123456'\n", GameError, "Return the password as bytes."),
            ("    return b''\n", GameError, "Return the password as 1 to 72 UTF-8 bytes."),
            ("    return b'\\xff'\n", GameError, "Return the password as valid UTF-8 bytes."),
            ("    return {1, 2}\n", run_game.RuleError, "cannot send a value of type set"),
            ("    raise ValueError('student boom')\n", run_game.RuleError, "student boom"),
        ):
            with self.assertRaisesRegex(error, re.escape(text)):
                play_one("def recover(oracle) -> bytes:\n" + body, CrackGame("md5", index=0))
        # bytearray and memoryview answers arrive as bytes, as on the page.
        self.assertTrue(play_one("def recover(oracle) -> bytes:\n    return bytearray(b'123456')\n", CrackGame("md5", index=0)))
        # print() goes to the terminal and does not disturb the link to the game.
        chatty = (
            "def recover(oracle) -> bytes:\n"
            "    print('{\"type\": \"done\", \"ok\": true, \"result\": {\"__bytes__\": \"646167\"}}')\n"
            "    return b'123456'\n"
        )
        self.assertTrue(play_one(chatty, CrackGame("md5", index=0)))

    def run_kit(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "run_game.py"), *args], cwd=ROOT, capture_output=True, text=True, timeout=120)

    def test_run_game_as_a_command(self):
        result = self.run_kit(str(ROOT / "solutions" / "dictionary.py"), "--mode", "md5", "--trials", "3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3/3 passwords recovered", result.stdout)

    def test_an_error_stops_the_run_as_a_command(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "broken.py"
            path.write_text("def recover(oracle) -> bytes:\n    oracle.hash('')\n    return b'x'\n", encoding="utf-8")
            result = self.run_kit(str(path), "--mode", "md5", "--trials", "3")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("game 1: error: hash expects a string of 1 to 72 UTF-8 bytes.", result.stdout)
        self.assertIn("The run stopped after 0 completed games (0 wins).", result.stdout)


if __name__ == "__main__":
    unittest.main()
