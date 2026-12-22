"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import itertools
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "reused-key-forgery.json").read_text(encoding="utf-8"))
MESSAGES = (FIXTURE["message_1"].encode(), FIXTURE["message_2"].encode())
NEW = FIXTURE["new_message"].encode()
SOLUTION = (ROOT / "solutions" / "reused_key.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "reused_key.py").read_text(encoding="utf-8")
SUBTRACTION = "difference = t1 - t2\n"
NINE_CASES = "for lost in range(-4, 5):"


def game_key(name):
    return bytes.fromhex(FIXTURE[name]["key"])


def fixed(name="game_a", exercise="reused-key"):
    first = game_key(name)
    second = first if exercise == "reused-key" else game_key("second_one_time_key")
    return oracle.sign_pair(exercise, (first, second), MESSAGES)


def value(game, name):
    return bytes.fromhex(FIXTURE[game][name])


def program(source):
    """Compile a program text the way run_game.py does, and return its entry point."""
    namespace = {"__name__": "__student__"}
    exec(compile(source, "<program>", "exec"), namespace)
    return namespace["forge"]


def play(source, exercise, signed=None):
    game = oracle.Game(exercise, signed)
    gate, errors = run_game.open_oracle(game)
    with contextlib.redirect_stdout(io.StringIO()) as printed:
        answer = program(source)(gate)
    if errors:
        raise errors[0]
    result = game.finish(run_game.as_sent(answer))
    return result._replace(detail=f"{result.detail}\n{printed.getvalue()}")


class FixtureTests(unittest.TestCase):
    def test_published_examples_are_reproduced(self):
        example = FIXTURE["rfc8439_2_5_2"]
        key = bytes.fromhex(example["key"])
        self.assertEqual(oracle.poly1305(key, example["message"].encode()).hex(), example["tag"])
        self.assertEqual([f"{number:x}" for number in oracle.key_numbers(key)], [example["clamped_r_hex"], example["s_hex"]])
        for row in FIXTURE["rfc8439_one_block"]:
            self.assertEqual(oracle.poly1305(bytes.fromhex(row["key"]), bytes.fromhex(row["data"])).hex(), row["tag"], row["name"])

    def test_openssl_tags_are_reproduced_and_judged_as_required(self):
        for name in ("game_a", "game_b"):
            signed, numbers = fixed(name), FIXTURE[name]
            self.assertEqual([tag.hex() for tag in signed.tags], [numbers["tag_1"], numbers["tag_2"]])
            self.assertEqual([f"{number:x}" for number in oracle.key_numbers(signed.keys[0])], [numbers["r_hex"], numbers["s_hex"]])
            won = oracle.judge(NEW, value(name, "new_tag"), signed)
            self.assertEqual((won.won, won.title), (True, "Forged tag accepted"))
        # The program that ignores the lost multiples of 2**128: wrong in game A, right in game B.
        lost = oracle.judge(NEW, value("game_a", "tag_without_the_lost_multiples"), fixed("game_a"))
        self.assertEqual((lost.won, lost.title), (False, "The receiver refused this tag"))
        self.assertIn(f"r was 0x{FIXTURE['game_a']['r_hex']} and s was 0x{FIXTURE['game_a']['s_hex']}", lost.detail)
        self.assertTrue(oracle.judge(NEW, value("game_b", "tag_without_the_lost_multiples"), fixed("game_b")).won)
        self.assertEqual(fixed(exercise="one-time-keys").tags[1].hex(), FIXTURE["second_one_time_key"]["tag_2"])


class GameTests(unittest.TestCase):
    def test_the_rules_have_the_same_numbers_as_the_page(self):
        self.assertEqual((oracle.INFO_LIMIT, oracle.MESSAGE_MAX_BYTES, oracle.TAG_BYTES), (8, 16, 16))
        self.assertEqual(oracle.AMOUNTS, (10, 99))
        self.assertEqual(oracle.PAYEES, ("Alice", "Bob", "Carol", "Dave", "Erin", "Frank", "Grace", "Heidi"))
        # Every name and every amount from 10 to 99 occurs in both places, and the two amounts are drawn separately.
        draws = [[message.decode().split() for message in oracle.fresh_messages()] for _ in range(3000)]
        self.assertEqual({(place, words[1]) for pair in draws for place, words in enumerate(pair)},
                         {(place, name) for place in (0, 1) for name in oracle.PAYEES})
        self.assertEqual({(place, words[2]) for pair in draws for place, words in enumerate(pair)},
                         {(place, f"${amount}") for place in (0, 1) for amount in range(10, 100)})
        self.assertGreater(sum(first[2] != second[2] for first, second in draws), 2700)

    def test_each_win_condition_matters_on_its_own(self):
        signed = fixed()
        good = value("game_a", "new_tag")
        self.assertTrue(oracle.judge(NEW, good, signed).won)
        # The receiver would accept both signed pairs, but they are not new.
        for message, tag in zip(signed.messages, signed.tags):
            self.assertTrue(oracle.verify(signed.keys[0], message, tag))
            self.assertEqual(oracle.judge(message, tag, signed).title, "The sender already signed this message")
        for index in (0, 15):
            wrong = bytes(byte ^ (at == index) for at, byte in enumerate(good))
            self.assertEqual(oracle.judge(NEW, wrong, signed).title, "The receiver refused this tag")
        self.assertFalse(oracle.judge(NEW + b" ", good, signed).won)

    def test_one_time_keys_are_judged_with_the_key_of_message_1(self):
        signed = fixed(exercise="one-time-keys")
        first, second = signed.keys
        self.assertTrue(oracle.judge(NEW, oracle.poly1305(first, NEW), signed).won)
        refused = oracle.judge(NEW, oracle.poly1305(second, NEW), signed)
        self.assertEqual((refused.won, refused.title), (False, "The receiver refused this tag"))
        self.assertIn("different key", refused.detail)

    def test_info_gives_the_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("reused-key", fixed()).info()
        self.assertEqual(facts, {"message_1": MESSAGES[0], "tag_1": value("game_a", "tag_1"),
                                 "message_2": MESSAGES[1], "tag_2": value("game_a", "tag_2")})
        for exercise in oracle.EXERCISES:
            pairs = [oracle.sign_pair(exercise) for _ in range(40)]
            self.assertEqual(len({key for pair in pairs for key in pair.keys}), 40 if exercise == "reused-key" else 80)
            self.assertGreater(len({pair.messages for pair in pairs}), 30)
            for pair in pairs:
                names = [message.split()[1] for message in pair.messages]
                self.assertNotEqual(*names)
                self.assertTrue({name.decode() for name in names} <= set(oracle.PAYEES))
                self.assertTrue(all(10 <= int(message.split(b"$")[1]) <= 99 and len(message) <= 16 for message in pair.messages))
        game = oracle.create_game("reused-key")
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "info"])

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        game = oracle.Game("reused-key", fixed())
        good = (NEW, value("game_a", "new_tag"))
        self.assertTrue(game.finish(good).won)
        self.assertTrue(game.finish({"message": good[0], "tag": good[1]}).won)
        for wrong in (None, 7, "text", good[1], list(good), (*good, good[1]), ("Pay Mallory $99", good[1]),
                      {"message": "Pay Mallory $99", "tag": good[1]}, {"message": NEW, "tag": "x" * 16},
                      {"text": NEW, "tag": good[1]}, {"message": NEW}, {"message": NEW, "tag": good[1], "extra": good[1]}):
            with self.assertRaises(TypeError, msg=repr(wrong)[:60]):
                game.finish(wrong)
        for wrong in ((b"", good[1]), (bytes(17), good[1]), (NEW, bytes(15)), (NEW, bytes(17)),
                      (b"\xff", good[1]), (b"\xed\xa0\x80", good[1]), (b"\xc0\x80", good[1]), (b"\xf4\x90\x80\x80", good[1])):
            with self.assertRaises(ValueError, msg=repr(wrong)[:60]):
                game.finish(wrong)
        # Text that is unusual but valid is judged, not refused.
        for odd in (bytes(16), b"\xef\xbb\xbfhi", "Café 🔐".encode()):
            self.assertFalse(game.finish((odd, good[1])).won)
        busy = oracle.Game("reused-key")
        for _ in range(oracle.INFO_LIMIT):
            busy.info()
        with self.assertRaises(RuntimeError):
            busy.info()

    def test_info_takes_no_argument_as_on_the_page(self):
        game = oracle.Game("reused-key", fixed())
        self.assertEqual(game.info(None), game.info())
        self.assertEqual(game.info([]), game.info())
        for wrong in (("please",), (0,), ([1],), (None, None)):
            with self.assertRaises(TypeError, msg=repr(wrong)) as caught:
                oracle.Game("reused-key").info(*wrong)
            self.assertIn("nothing between the parentheses", str(caught.exception))


class ProgramTests(unittest.TestCase):
    def test_solution_wins_with_a_reused_key_and_never_with_one_time_keys(self):
        for name in ("game_a", "game_b"):
            self.assertTrue(play(SOLUTION, "reused-key", fixed(name)).won)
        for _ in range(200):
            self.assertTrue(play(SOLUTION, "reused-key").won)
            result = play(SOLUTION, "one-time-keys")
            self.assertFalse(result.won)
            self.assertIn("No r fits.", result.detail)

    def test_the_control_and_the_starter_lose(self):
        self.assertEqual(SOLUTION.count(SUBTRACTION), 1)
        control = SOLUTION.replace(SUBTRACTION, "difference = t1\n")
        for exercise in oracle.EXERCISES:
            for _ in range(20):
                self.assertEqual(play(control, exercise).title, "The receiver refused this tag")
                self.assertEqual(play(STARTER, exercise).title, "The receiver refused this tag")

    def test_the_program_that_ignores_the_lost_multiples_wins_11_of_48_games(self):
        self.assertEqual(SOLUTION.count(NINE_CASES), 1)
        short = SOLUTION.replace(NINE_CASES, "for lost in range(0, 1):")
        self.assertFalse(play(short, "reused-key", fixed("game_a")).won)
        self.assertTrue(play(short, "reused-key", fixed("game_b")).won)
        wins = sum(play(short, "reused-key").won for _ in range(960))
        # Expected 960 * 11 / 48 = 220 wins, standard deviation 13. The range is six deviations wide on each side.
        self.assertTrue(142 <= wins <= 298, wins)

    def test_pairs_of_messages_in_this_game_leave_exactly_one_r(self):
        """No key can leave a second clamped r: checked here for a part of all pairs with different names."""
        names = oracle.PAYEES
        messages = [(name, f"Pay {name} ${amount}".encode()) for name in names for amount in range(10, 100)]
        pairs = [(a[1], b[1]) for a, b in itertools.combinations(messages, 2) if a[0] != b[0]]
        self.assertEqual(len(pairs), 226_800)
        for one, two in pairs[::97]:
            self.assertFalse(second_r_possible(one, two), (one, two))
        # The check can fail: these two messages name the same person and differ in one byte.
        self.assertTrue(second_r_possible(b"Pay Bob $20", b"Pay Bob $21"))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for name, extra, line in (
            ("solutions/reused_key.py", [], "reused-key: 2/2 wins"),
            ("solutions/reused_key.py", ["--exercise", "one-time-keys"], "one-time-keys: 0/2 wins"),
            ("starters/reused_key.py", [], "reused-key: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / name), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


def second_r_possible(one, two):
    """Can some clamped r and a second candidate r + j * 2**128 / (c1 - c2) both be clamped?"""
    c1, c2 = (int.from_bytes(message + b"\x01", "little") for message in (one, two))
    step = 2**128 * pow(c1 - c2, -1, oracle.P) % oracle.P
    return any(difference_of_clamped(min(j * step % oracle.P, -j * step % oracle.P)) for j in range(1, 9))


def difference_of_clamped(distance):
    """Is `distance` the difference of two clamped numbers? Add it bit by bit and follow every possible carry."""
    if distance >= 2**124:
        return False
    carries = {0}
    for bit in range(124):
        allowed = (0, 1) if oracle.CLAMP >> bit & 1 else (0,)
        sums = [low + carry + (distance >> bit & 1) for low in allowed for carry in carries]
        carries = {total >> 1 for total in sums if total & 1 in allowed}
        if not carries:
            return False
    return 0 in carries


if __name__ == "__main__":
    unittest.main()
