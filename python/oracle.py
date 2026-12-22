"""The Poly1305 game: two short messages signed by a sender, then a forged tag for a third one.

Every game makes new random keys and two new messages, such as "Pay Alice $10", and signs both.
Your program receives the two messages and the two tags. It returns a new message and a tag. You
win when the receiver accepts them.

    reused-key      the sender used one key for both messages: this breaks the one-time rule
    one-time-keys   the sender used a new key for each message: here no program should win

The receiver always checks your answer with the key of message 1.

This file is a separate Python version of the game on the page. It uses only the Python standard
library.
"""

import hmac
import json
import secrets
from collections import namedtuple

EXERCISES = ("reused-key", "one-time-keys")
INFO_LIMIT = 8
MESSAGE_MAX_BYTES = 16
TAG_BYTES = 16
PAYEES = ("Alice", "Bob", "Carol", "Dave", "Erin", "Frank", "Grace", "Heidi")
AMOUNTS = (10, 99)

P = 2**130 - 5
CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF

Signed = namedtuple("Signed", "exercise keys messages tags")
Result = namedtuple("Result", "won title detail")

SHAPE = (
    f"forge(oracle) must return two bytes values: the new message (1 to {MESSAGE_MAX_BYTES} bytes), "
    f"then its tag ({TAG_BYTES} bytes). End your function with: return message, tag"
)


def key_numbers(key):
    """The two halves of a 32-byte key as numbers: r after clamping, and s."""
    return int.from_bytes(key[:16], "little") & CLAMP, int.from_bytes(key[16:], "little")


def poly1305(key, message):
    """The Poly1305 tag of a message of any length (RFC 8439, section 2.5)."""
    if len(key) != 32:
        raise ValueError("a Poly1305 key has 32 bytes")
    r, s = key_numbers(key)
    accumulator = 0
    for start in range(0, len(message), 16):
        block = message[start:start + 16] + b"\x01"
        accumulator = (accumulator + int.from_bytes(block, "little")) * r % P
    return ((accumulator + s) % 2**128).to_bytes(16, "little")


def verify(key, message, tag):
    """The receiver: compute the tag again and compare all 16 bytes."""
    return hmac.compare_digest(poly1305(key, message), tag)


def fresh_messages():
    """Two new messages to two different people."""
    first = secrets.randbelow(len(PAYEES))
    second = (first + 1 + secrets.randbelow(len(PAYEES) - 1)) % len(PAYEES)
    low, high = AMOUNTS
    return tuple(f"Pay {PAYEES[who]} ${low + secrets.randbelow(high - low + 1)}".encode("ascii") for who in (first, second))


def sign_pair(exercise, keys=None, messages=None):
    """The sender: sign two messages with one key, or with a new key for each message."""
    if keys is None:
        first = secrets.token_bytes(32)
        keys = (first, first if exercise == "reused-key" else secrets.token_bytes(32))
    messages = tuple(messages or fresh_messages())
    return Signed(exercise, tuple(keys), messages, tuple(poly1305(key, message) for key, message in zip(keys, messages)))


def read_answer(answer):
    """Check the answer in the same order as the page. Every refusal ends the game as an error."""
    if isinstance(answer, bytes):
        raise TypeError(f"forge(oracle) returned one bytes value. {SHAPE}")
    if isinstance(answer, tuple) and len(answer) == 2:
        if not all(isinstance(value, bytes) for value in answer):
            raise TypeError("forge(oracle) must return tuple[bytes, bytes]: (message, tag).")
        message, tag = answer
    elif isinstance(answer, dict) and set(answer) == {"message", "tag"}:
        message, tag = answer["message"], answer["tag"]
        if not isinstance(message, bytes):
            raise TypeError(f"The message must be bytes. {SHAPE}")
        if not isinstance(tag, bytes):
            raise TypeError(f"The tag must be bytes. {SHAPE}")
    else:
        raise TypeError(SHAPE)
    if not 1 <= len(message) <= MESSAGE_MAX_BYTES:
        raise ValueError(f"Wrong length: the message must have 1 to {MESSAGE_MAX_BYTES} bytes (one block), but it has {len(message)} bytes.")
    if len(tag) != TAG_BYTES:
        raise ValueError(f"Wrong length: the tag must be exactly {TAG_BYTES} bytes, but it has {len(tag)} bytes.")
    try:
        message.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError('The message must be text (UTF-8), because the receiver in this lab reads text. For example: b"Pay Mallory $99".') from None
    return message, tag


def judge(message, tag, signed):
    """You win when the message is new and the receiver accepts its tag. Name the first thing that failed."""
    if message in signed.messages:
        return Result(False, "The sender already signed this message",
                      "a forgery needs a message that is different from message 1 and from message 2")
    if verify(signed.keys[0], message, tag):
        return Result(True, "Forged tag accepted",
                      f"the receiver accepted your tag for {json.dumps(message.decode('utf-8'), ensure_ascii=False)}, which the sender never signed")
    if signed.exercise == "reused-key":
        r, s = key_numbers(signed.keys[0])
        return Result(False, "The receiver refused this tag",
                      f"the tag does not match your message under the reused key; in this game r was {r:#x} and s was {s:#x}")
    return Result(False, "The receiver refused this tag",
                  "the tag does not match your message under the key of message 1; message 2 was signed with a different key")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, signed=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._signed = signed or sign_pair(exercise)
        self._calls = 0

    def info(self, *arguments):
        """The two messages and the two tags."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        # As on the page, None and an empty list count as nothing between the parentheses.
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        signed = self._signed
        return {
            "message_1": signed.messages[0],
            "tag_1": signed.tags[0],
            "message_2": signed.messages[1],
            "tag_2": signed.tags[1],
        }

    def finish(self, answer):
        message, tag = read_answer(answer)
        return judge(message, tag, self._signed)


def create_game(exercise):
    return Game(exercise)
