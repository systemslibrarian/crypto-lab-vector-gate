"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import secrets
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import ed25519  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "altered-signature.json").read_text(encoding="utf-8"))
SEED = bytes.fromhex(FIXTURE["seed"])
KEY = bytes.fromhex(FIXTURE["public_key"])
MESSAGE = bytes.fromhex(FIXTURE["message"])
GENUINE = bytes.fromhex(FIXTURE["signature"])
OTHER_MESSAGE = bytes.fromhex(FIXTURE["other_message"])
OTHER_SIGNATURE = bytes.fromhex(FIXTURE["other_signature"])
ANSWERS = {row["name"]: (bytes.fromhex(row["message"]), bytes.fromhex(row["signature"])) for row in FIXTURE["answers"]}
SOLUTION = ROOT / "solutions" / "altered_signature.py"
STARTER = ROOT / "starters" / "altered_signature.py"


def with_s(signature, change):
    return signature[:32] + change(int.from_bytes(signature[32:], "little")).to_bytes(32, "little")


def new_game():
    return oracle.Game("altered-signature", SEED, MESSAGE)


def conditions(message, signature, signed=(MESSAGE,), handed_out=(GENUINE,), key=KEY):
    return oracle.evaluate(message, signature, key, list(signed), list(handed_out))[:5]


class CurveTests(unittest.TestCase):
    def test_the_signer_reproduces_rfc_8032_and_openssl(self):
        self.assertEqual(oracle.L, int(FIXTURE["L"]))
        for row in FIXTURE["rfc8032"]:
            seed = bytes.fromhex(row["seed"])
            self.assertEqual(ed25519.public_key(seed).hex(), row["public_key"], row["name"])
            self.assertEqual(ed25519.sign(seed, bytes.fromhex(row["message"])).hex(), row["signature"], row["name"])
        self.assertEqual(ed25519.public_key(SEED), KEY)
        self.assertEqual(ed25519.sign(SEED, MESSAGE), GENUINE)
        self.assertEqual(ed25519.sign(SEED, OTHER_MESSAGE), OTHER_SIGNATURE)

    def test_both_modes_decide_the_computed_answers_and_wycheproof_as_required(self):
        for row in FIXTURE["answers"]:
            message, signature = ANSWERS[row["name"]]
            self.assertEqual(oracle.verify(KEY, message, signature, range_rule=False).accepted, row["range_off_accepts"], row["name"])
            self.assertEqual(oracle.verify(KEY, message, signature, range_rule=True).accepted, not row["range_on_rejects"], row["name"])
        for row in FIXTURE["wycheproof"]:
            values = [bytes.fromhex(row[name]) for name in ("public_key", "message", "signature")]
            self.assertEqual(oracle.verify(*values, range_rule=False).accepted, row["range_off_accepts"], row["tcId"])
            self.assertEqual(oracle.verify(*values, range_rule=True).accepted, row["range_on_accepts"], row["tcId"])

    def test_only_one_spelling_of_a_point_is_read(self):
        zero = ed25519.ZERO
        self.assertTrue(ed25519.same(ed25519.decode((1).to_bytes(32, "little")), zero))
        for data in ((ed25519.P + 1).to_bytes(32, "little"), (1 + 2**255).to_bytes(32, "little"), (2).to_bytes(32, "little"), bytes(31)):
            self.assertIsNone(ed25519.decode(data), data.hex())


class GameTests(unittest.TestCase):
    def test_every_computed_answer_gets_the_required_decision(self):
        titles = {
            "S + L": "Changed signature accepted",
            "S + 15L, the largest multiple that fits": "Changed signature accepted",
            "the genuine signature": "This signature came from the game",
            "S + L for the other message": "This message was never signed",
            "the other message with its own S + L": "This message was never signed",
            "a second valid signature with another nonce": "Both verifiers accepted it",
        }
        for row in FIXTURE["answers"]:
            self.assertEqual(conditions(*ANSWERS[row["name"]]), (row["signed_message"], row["new_signature"], row["range_off_accepts"], row["range_on_rejects"], row["won"]), row["name"])
            result = new_game().finish(ANSWERS[row["name"]])
            self.assertEqual((result.won, result.title), (row["won"], titles.get(row["name"], "The verifier with the range rule off rejected it")), row["name"])

    def test_each_win_condition_matters_on_its_own(self):
        altered = ANSWERS["S + L"]
        self.assertEqual(conditions(*altered), (True, True, True, True, True))
        self.assertEqual(conditions(*ANSWERS["the other message with its own S + L"]), (False, True, True, True, False))
        self.assertEqual(conditions(*altered, handed_out=(GENUINE, altered[1])), (True, False, True, True, False))
        self.assertEqual(conditions(*ANSWERS["S + 2^253"]), (True, True, False, True, False))
        self.assertEqual(conditions(*ANSWERS["a second valid signature with another nonce"]), (True, True, True, False, False))
        # Whole messages and whole signatures are compared.
        self.assertFalse(conditions(MESSAGE[:-1], altered[1])[0])
        self.assertTrue(conditions(*altered, handed_out=(GENUINE, altered[1][:63]))[1])

    def test_a_rejection_names_its_reason(self):
        not_a_point = (2).to_bytes(32, "little") + GENUINE[32:]
        self.assertEqual(oracle.verify(KEY, MESSAGE, not_a_point, True).stage, "R")
        self.assertEqual(new_game().finish((MESSAGE, not_a_point)).detail, "The first half, R, is not a point on the curve.")
        self.assertIn("[S]B = R + [k]A failed", new_game().finish(ANSWERS["S + 1"]).detail)
        self.assertEqual(oracle.verify(KEY, MESSAGE, with_s(GENUINE, lambda s: s + oracle.L), True).reason, "S >= L")
        early = oracle.judge(*ANSWERS["S + L"], not_a_point[:32], [MESSAGE], [GENUINE])
        self.assertEqual((early.won, early.detail), (False, "The verifier stopped early: Public-key decode failed."))
        self.assertEqual(oracle.verify(KEY, MESSAGE, GENUINE[:63], False).stage, "length")

    def test_every_multiple_of_l_that_fits_wins_and_only_for_its_own_message(self):
        top = FIXTURE["largest_multiple"]
        self.assertEqual(top, (2**256 - 1 - int.from_bytes(GENUINE[32:], "little")) // oracle.L)
        for j in range(1, top + 1):
            self.assertTrue(new_game().finish((MESSAGE, with_s(GENUINE, lambda s: s + j * oracle.L))).won, j)
        with self.assertRaises(OverflowError):
            with_s(GENUINE, lambda s: s + (top + 1) * oracle.L)
        other = oracle.Game("altered-signature", SEED, OTHER_MESSAGE)
        self.assertFalse(other.finish(ANSWERS["S + L"]).won)
        self.assertFalse(oracle.Game("altered-signature", secrets.token_bytes(32), MESSAGE).finish(ANSWERS["S + L"]).won)

    def test_answers_without_the_idea_never_win(self):
        tries = [ANSWERS[row["name"]] for row in FIXTURE["answers"] if not row["won"]]
        for position in (32, 40, 50, 63):
            for bit in (0, 7):
                changed = bytearray(GENUINE)
                changed[position] ^= 1 << bit
                tries.append((MESSAGE, bytes(changed)))
        tries += [(MESSAGE, bytes([255]) * 64), (MESSAGE, with_s(GENUINE, lambda s: 0)), (GENUINE, with_s(GENUINE, lambda s: s + oracle.L))]
        tries += [(MESSAGE, secrets.token_bytes(64)) for _ in range(5)] + [(MESSAGE, GENUINE[:32] + secrets.token_bytes(32)) for _ in range(5)]
        for message, signature in tries:
            self.assertFalse(new_game().finish((message, signature)).won, signature.hex())

    def test_every_game_has_a_new_key_and_a_new_message(self):
        messages = [oracle.fresh_message().decode() for _ in range(300)]
        self.assertEqual(len(set(messages)), 300)
        for line in messages:
            self.assertRegex(line, r"^Pay [1-9]\d{0,4} coins to user-[0-9a-f]{8}$")
        self.assertGreater(len({line.split()[1] for line in messages}), 200)
        self.assertGreater(len({line.split("-")[1] for line in messages}), 200)
        self.assertGreater(max(int(line.split()[1]) for line in messages), 256)
        first, second = oracle.create_game("altered-signature").info(), oracle.create_game("altered-signature").info()
        self.assertNotEqual(first["public_key"], second["public_key"])
        self.assertNotEqual(first["message"], second["message"])
        self.assertTrue(oracle.verify(first["public_key"], first["message"], first["signature"], True).accepted)

    def test_info_gives_the_three_public_values(self):
        for arguments in ((), ([],), ((),)):
            self.assertEqual(new_game().info(*arguments), {"public_key": KEY, "message": MESSAGE, "signature": GENUINE})
        self.assertEqual(list(new_game().info()), ["public_key", "message", "signature"])

    def test_sign_is_counted_and_what_it_signs_and_hands_out_counts(self):
        game = new_game()
        self.assertEqual(game.sign(OTHER_MESSAGE), OTHER_SIGNATURE)
        self.assertEqual(game.sign(OTHER_MESSAGE), OTHER_SIGNATURE)
        self.assertTrue(game.finish((OTHER_MESSAGE, with_s(OTHER_SIGNATURE, lambda s: s + oracle.L))).won)
        given = new_game()
        given.sign(OTHER_MESSAGE)
        self.assertEqual(given.finish((OTHER_MESSAGE, OTHER_SIGNATURE)).title, "This signature came from the game")
        empty = new_game()
        self.assertTrue(empty.finish((b"", with_s(empty.sign(b""), lambda s: s + 2 * oracle.L))).won)
        self.assertEqual(len(new_game().sign(bytes(oracle.SIGN_MESSAGE_LIMIT))), 64)

    def test_answers_may_be_a_pair_or_the_page_form(self):
        altered = ANSWERS["S + L"]
        self.assertTrue(new_game().finish({"message": altered[0], "tag": altered[1]}).won)
        self.assertTrue(new_game().finish(altered).won)

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        message, signature = ANSWERS["S + L"]
        for wrong in (None, 7, "", signature, [message, signature], (message, signature, b""), (message.decode(), signature), (message, signature.hex()), {"message": message}, {"message": message, "tag": signature, "x": 1}, {"m": message, "tag": signature}):
            with self.assertRaisesRegex(TypeError, "two bytes values: return message, signature"):
                new_game().finish(wrong)
        for length in (0, 32, 63, 65):
            with self.assertRaisesRegex(ValueError, f"exactly 64 bytes, R and then S, but it has {length} bytes"):
                new_game().finish((message, bytes(length)))
        # The page takes at most 16,384 bytes in one value. A longer message is an error there too, not a loss.
        self.assertEqual(new_game().finish((bytes(16_384), signature)).title, "This message was never signed")
        with self.assertRaisesRegex(ValueError, "at most 16384 bytes, but it has 16385"):
            new_game().finish((bytes(16_385), signature))
        for wrong in (("message",), (None,), ([1],), (1, 2), (b"",)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                new_game().info(*wrong)
        for wrong in ((), (5,), ("hello",), (None,), ([],), (b"a", b"b"), ([1, 2],), (bytes(oracle.SIGN_MESSAGE_LIMIT + 1),)):
            with self.assertRaisesRegex(TypeError, "one bytes value of at most 256 bytes"):
                new_game().sign(*wrong)
        self.assertEqual((oracle.INFO_LIMIT, oracle.SIGN_LIMIT, oracle.SIGN_MESSAGE_LIMIT), (8, 3, 256))
        for limit, call, words in ((oracle.INFO_LIMIT, lambda game: game.info(), "at most 8 calls"), (oracle.SIGN_LIMIT, lambda game: game.sign(b"x"), "allows 3 oracle calls")):
            game = new_game()
            for _ in range(limit):
                call(game)
            with self.assertRaisesRegex(RuntimeError, words):
                call(game)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_the_starter_lose(self):
        source = SOLUTION.read_text(encoding="utf-8")
        control = source.replace("new_S = S + L", "new_S = S + 1")
        self.assertNotEqual(control, source)
        start = run_game.load_program(SOLUTION)
        starter = run_game.load_program(STARTER)
        for _ in range(4):
            self.assertTrue(run_game.play(start(), "altered-signature").won)
            with contextlib.redirect_stdout(io.StringIO()):  # the starter prints what it received
                self.assertEqual(run_game.play(starter(), "altered-signature").title, "This signature came from the game")
            namespace = {}
            exec(control, namespace)
            self.assertEqual(run_game.play(namespace["forge"], "altered-signature").title, "The verifier with the range rule off rejected it")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, line in (("solutions", "altered-signature: 3/3 wins"), ("starters", "altered-signature: 0/3 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "altered_signature.py"), "--trials", "3"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
