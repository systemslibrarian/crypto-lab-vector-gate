"""The Vector Gate game: a changed signature for a message that was already signed.

Every game makes a new Ed25519 key pair and a new payment message, and signs the message once.
Your job is to return the same message with different 64 bytes that the verifier with the range
rule off accepts. The verifier with the range rule on must reject the same bytes.

This file is a separate Python version of the lab's verifier and of the rules on the page. It
uses only the Python standard library.
"""

import hashlib
import secrets
from collections import namedtuple

from labkit import ed25519

EXERCISES = ("altered-signature",)
INFO_LIMIT = 8
SIGN_LIMIT = 3
SIGN_MESSAGE_LIMIT = 256
SIGNATURE_LENGTH = 64
MAX_ANSWER = 16_384  # the page takes at most this many bytes in one value
L = ed25519.L

Check = namedtuple("Check", "accepted stage reason")
Result = namedtuple("Result", "won title detail")
Conditions = namedtuple("Conditions", "signed_message new_signature range_off_accepts range_on_rejects won range_off range_on")

PAIR = "forge(oracle) must return two bytes values: return message, signature"


def verify(public_key, message, signature, range_rule):
    """The lab's verifier, step by step: lengths, the key A, the point R, the number S, the
    check [S]B = R + [k]A, and, only when range_rule is True, the rule 0 <= S < L."""
    if len(public_key) != 32 or len(signature) != SIGNATURE_LENGTH:
        return Check(False, "length", "Expected 32-byte key and 64-byte signature")
    A = ed25519.decode(public_key)
    if A is None:
        return Check(False, "public-key", "Public-key decode failed")
    R = ed25519.decode(signature[:32])
    if R is None:
        return Check(False, "R", "R decode failed")
    S = int.from_bytes(signature[32:], "little")
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % L
    equation = ed25519.same(ed25519.multiply(S, ed25519.BASE), ed25519.add(R, ed25519.multiply(k, A)))
    in_range = S < L
    accepted = equation and (in_range or not range_rule)
    if range_rule and not in_range:
        return Check(accepted, "decision", "S >= L")
    return Check(accepted, "decision", "Group equation matched" if equation else "Group equation mismatch")


def evaluate(message, signature, public_key, signed_messages, handed_out):
    """Each of the four win conditions on its own."""
    signed = any(message == item for item in signed_messages)
    new = all(signature != item for item in handed_out)
    range_off = verify(public_key, message, signature, range_rule=False)
    range_on = verify(public_key, message, signature, range_rule=True)
    won = signed and new and range_off.accepted and not range_on.accepted
    return Conditions(signed, new, range_off.accepted, not range_on.accepted, won, range_off, range_on)


def _rejection(check):
    if check.stage == "R":
        return "The first half, R, is not a point on the curve."
    if check.stage != "decision":
        return f"The verifier stopped early: {check.reason}."
    return "The check [S]B = R + [k]A failed for these 64 bytes and this message."


def judge(message, signature, public_key, signed_messages, handed_out):
    """Name the first thing that went wrong, with the same titles as the page."""
    result = evaluate(message, signature, public_key, signed_messages, handed_out)
    if not result.signed_message:
        return Result(False, "This message was never signed", "return a message that the signer signed in this game, byte for byte")
    if not result.new_signature:
        return Result(False, "This signature came from the game", "return different bytes that the verifier with the range rule off still accepts")
    if not result.range_off_accepts:
        return Result(False, "The verifier with the range rule off rejected it", _rejection(result.range_off))
    if not result.range_on_rejects:
        return Result(False, "Both verifiers accepted it", "the verifier with the range rule on accepted the same 64 bytes")
    return Result(True, "Changed signature accepted", "the verifier with the range rule on rejected the same bytes, because S is not smaller than L")


def read_answer(answer):
    """The answer is (message, signature). The page also takes {"message": ..., "tag": ...}."""
    if isinstance(answer, tuple) and len(answer) == 2:
        message, signature = answer
    elif isinstance(answer, dict) and sorted(answer) == ["message", "tag"]:
        message, signature = answer["message"], answer["tag"]
    else:
        raise TypeError(PAIR)
    if not isinstance(message, bytes) or not isinstance(signature, bytes):
        raise TypeError(PAIR)
    if len(signature) != SIGNATURE_LENGTH:
        raise ValueError(f"The signature must be exactly 64 bytes, R and then S, but it has {len(signature)} bytes.")
    if len(message) > MAX_ANSWER:
        raise ValueError(f"The message may have at most {MAX_ANSWER} bytes, but it has {len(message)}.")
    return message, signature


def fresh_message():
    """A new payment message: an amount from 1 to 65536 and a user name with 8 hex digits."""
    return f"Pay {1 + secrets.randbelow(65536)} coins to user-{secrets.token_hex(4)}".encode()


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, seed=None, message=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._seed = seed or secrets.token_bytes(32)
        self._public_key = ed25519.public_key(self._seed)
        self._message = fresh_message() if message is None else message
        self._signature = ed25519.sign(self._seed, self._message)
        self._signed_messages = [self._message]
        self._handed_out = [self._signature]
        self._info_calls = 0
        self._sign_calls = 0

    def info(self, *arguments):
        """The public key, the message and its signature (R, then S with its lowest byte first)."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        if arguments not in ((), ([],), ((),)):  # an empty list counts as nothing, as on the page
            raise TypeError("call oracle.info() with nothing between the parentheses")
        return {"public_key": self._public_key, "message": self._message, "signature": self._signature}

    def sign(self, *arguments):
        """The signature of a message of your choice, at most 256 bytes. It counts as handed out."""
        self._sign_calls += 1
        if self._sign_calls > SIGN_LIMIT:
            raise RuntimeError(f"Over budget: this game allows {SIGN_LIMIT} oracle calls")
        if len(arguments) != 1 or not isinstance(arguments[0], bytes) or len(arguments[0]) > SIGN_MESSAGE_LIMIT:
            raise TypeError(f'oracle.sign(message) needs one bytes value of at most {SIGN_MESSAGE_LIMIT} bytes, for example oracle.sign(b"hello")')
        signature = ed25519.sign(self._seed, arguments[0])
        self._signed_messages.append(arguments[0])
        self._handed_out.append(signature)
        return signature

    def finish(self, answer):
        message, signature = read_answer(answer)
        return judge(message, signature, self._public_key, self._signed_messages, self._handed_out)


def create_game(exercise):
    return Game(exercise)
