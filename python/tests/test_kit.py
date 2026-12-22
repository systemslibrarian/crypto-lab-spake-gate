"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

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
from labkit import spake  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "stolen-records.json").read_text(encoding="utf-8"))
BALANCED, AUGMENTED, WRONG = FIXTURE["spake2"], FIXTURE["spake2plus"], FIXTURE["wrong_guess"]
FILES = {"weak-password": "weak_password.py", "strong-password": "strong_password.py"}
SECRET, PASSWORD = bytes.fromhex(BALANCED["w"]), AUGMENTED["password"]


def fixture_theft():
    """The two fixed users of the fixture, registered by the kit's own code."""
    return oracle.Theft(
        oracle.register_balanced(*(BALANCED[key] for key in ("password", "client", "server", "salt"))),
        oracle.register_augmented(*(AUGMENTED[key] for key in ("password", "client", "server", "salt"))),
    )


def game(exercise="weak-password"):
    return oracle.Game(exercise, fixture_theft())


class ProtocolTests(unittest.TestCase):
    def test_openssl_registration_values_are_reproduced(self):
        theft = fixture_theft()
        self.assertEqual(theft.balanced.w, int(BALANCED["w"], 16))
        self.assertEqual(theft.augmented.w0, int(AUGMENTED["w0"], 16))
        self.assertEqual(spake.encode(theft.augmented.l).hex(), AUGMENTED["L"])
        for user in (AUGMENTED, WRONG):
            packed = spake.pack(user["password"], user["client"], user["server"])
            self.assertEqual(packed.hex(), user["password_input"])
            self.assertEqual(game().pbkdf2([packed])[0].hex(), user["pbkdf2_output"])
            numbers = spake.spake2plus_numbers(user["password"], user["client"], user["server"], user["salt"], 2000)
            self.assertEqual(numbers, (int(user["w0"], 16), int(user["w1"], 16)))

    def test_rfc_9382_appendix_b_is_reproduced(self):
        rfc = FIXTURE["rfc9382_appendix_b"]
        w, x, y = (int(rfc[name], 16) for name in ("w", "x", "y"))
        views = spake.spake2_login(w, w, rfc["A"], rfc["B"], x, y)
        self.assertEqual(views[0], views[1])
        self.assertEqual(spake.encode(views[0].share_a).hex(), rfc["pA"])
        self.assertEqual(spake.encode(views[0].share_b).hex(), rfc["pB"])
        self.assertEqual(views[0].transcript.hex(), rfc["TT"])
        self.assertEqual(views[0].confirm_a.hex(), rfc["A conf"])

    def test_rfc_9383_appendix_c_is_reproduced(self):
        rfc = FIXTURE["rfc9383_appendix_c"]
        w0, w1, x, y = (int(rfc[name], 16) for name in ("w0", "w1", "x", "y"))
        point_l = spake.multiply(spake.P, w1)
        self.assertEqual(spake.encode(point_l).hex(), rfc["L"])
        views = spake.spake2plus_login(w0, point_l, w0, w1, rfc["context"], rfc["idProver"], rfc["idVerifier"], x, y)
        self.assertEqual(views[0], views[1])
        self.assertEqual(spake.encode(views[0].share_p).hex(), rfc["shareP"])
        self.assertEqual(spake.encode(views[0].share_v).hex(), rfc["shareV"])
        self.assertEqual(views[0].transcript.hex(), rfc["TT"])
        self.assertEqual(views[0].confirm_p.hex(), rfc["HMAC(K_confirmP, shareV)"])


class GameTests(unittest.TestCase):
    def test_info_gives_the_two_stolen_records_and_the_list(self):
        facts = game().info()
        self.assertEqual(facts["words"], list(oracle.WORDS))
        self.assertEqual((len(oracle.WORDS), len(set(oracle.WORDS))), (64, 64))
        self.assertEqual(facts["spake2"], {"client": BALANCED["client"], "server": BALANCED["server"], "w": SECRET})
        self.assertEqual(facts["spake2plus"], {
            "client": AUGMENTED["client"], "server": AUGMENTED["server"], "salt": AUGMENTED["salt"], "iterations": 2000,
            "w0": bytes.fromhex(AUGMENTED["w0"]), "L": bytes.fromhex(AUGMENTED["L"]),
        })

    def test_every_game_registers_new_users(self):
        first, second = oracle.create_game("weak-password").info(), oracle.create_game("strong-password").info()
        for record, key in (("spake2", "client"), ("spake2", "w"), ("spake2plus", "client"),
                            ("spake2plus", "salt"), ("spake2plus", "w0"), ("spake2plus", "L")):
            self.assertNotEqual(first[record][key], second[record][key], key)
        with self.assertRaises(ValueError):
            oracle.create_game("other")

    def test_each_login_matters_on_its_own(self):
        other = bytes([7]) * 32
        for secret, password, won, title in (
            (SECRET, PASSWORD, True, "Both servers let you in"),
            (SECRET, "letmein", False, "Only the SPAKE2 server let you in"),
            (other, PASSWORD, False, "Only the SPAKE2+ server let you in"),
            (other, "letmein", False, "Both servers refused the login"),
            (bytes(32), "letmein", False, "Both servers refused the login"),
        ):
            result = game().finish((secret, password))
            self.assertEqual((result.won, result.title), (won, title))

    def test_the_text_gives_the_reason_and_counts_the_guesses(self):
        self.assertIn("You tested no guess.", game().finish((SECRET, PASSWORD)).detail)
        self.assertIn('"letmein" is on the list, but it is not the password of', game().finish((SECRET, "letmein")).detail)
        self.assertIn('"x" is not on the list, so it is not the password of', game().finish((SECRET, "x")).detail)
        self.assertIn("20 random characters", game("strong-password").finish((SECRET, "x")).detail)
        played = game()
        played.pbkdf2([b"a", b"b"])
        played.pbkdf2(b"a", b"b")
        self.assertIn("You tested 4 guesses", played.finish((SECRET, PASSWORD)).detail)

    def test_wrong_calls_stop_the_game(self):
        for argument, error in (
            (b"password", TypeError), ("password", TypeError), ([], ValueError), (["password"], TypeError),
            ([b"a", 7], TypeError), ([b""], ValueError), ([b"a", bytes(257)], ValueError),
        ):
            with self.assertRaises(error, msg=argument):
                game().pbkdf2(argument)
        with self.assertRaises(TypeError):
            game().info("w")
        played = game()
        for _ in range(oracle.INFO_LIMIT):
            played.info()
        with self.assertRaises(RuntimeError):
            played.info()

    def test_more_than_128_guesses_stop_the_game(self):
        played = game()
        self.assertEqual(len(played.pbkdf2([b"a"] * 128)), 128)
        with self.assertRaisesRegex(RuntimeError, "allows 128 guesses in total.*brings your total to 129"):
            played.pbkdf2([b"a"])

    def test_wrong_answers_are_errors(self):
        for answer, error in (
            (SECRET, TypeError), ("password", TypeError), (None, TypeError), ((SECRET,), TypeError), ((SECRET, "a", "b"), TypeError),
            (("password", SECRET), TypeError), ((SECRET[:31], "a"), ValueError), ((SECRET + b"a", "a"), ValueError),
            ((SECRET, b"a"), TypeError), ((SECRET, None), TypeError), ((SECRET, ""), ValueError),
            ((SECRET, "x" * 65), ValueError), ((SECRET, "caf\u00e9"), ValueError), ((SECRET, "a\n"), ValueError),
        ):
            with self.assertRaises(error, msg=answer):
                game().finish(answer)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_program_without_the_search_loses(self):
        solution = run_game.load_program(ROOT / "solutions" / "weak_password.py")
        self.assertTrue(run_game.play(solution(), "weak-password").won)

        def no_search(game):
            info = game.info()
            return info["spake2"]["w"], info["spake2plus"]["w0"].hex()

        self.assertEqual(run_game.play(no_search, "weak-password").title, "Only the SPAKE2 server let you in")

    def test_a_password_outside_the_list_protects_only_the_spake2plus_user(self):
        solution = run_game.load_program(ROOT / "solutions" / "strong_password.py")
        self.assertEqual(run_game.play(solution(), "strong-password").title, "Only the SPAKE2 server let you in")

    def test_both_solutions_are_the_same_program(self):
        def code(name):
            lines = (ROOT / "solutions" / name).read_text(encoding="utf-8").splitlines()
            return [line for line in lines if not line.strip().startswith("#")]

        self.assertEqual(code("weak_password.py"), code("strong_password.py"))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, exercise, line in (
            ("solutions", "weak-password", "weak-password: 1/1 wins"),
            ("starters", "weak-password", "weak-password: 0/1 wins"),
            ("starters", "strong-password", "strong-password: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / FILES[exercise]), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
