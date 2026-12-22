"""The SPAKE Gate game: two stolen server records, and two servers that check your logins.

Every game registers two new users. One uses SPAKE2, and that server stores w. The other uses
SPAKE2+, and that server stores w0 and L. You receive both records and must log in as both users.

This file is a separate Python version of the game on the page. It uses only the Python standard
library. The two protocols are in labkit/spake.py.
"""

import hashlib
import secrets
from collections import namedtuple
from pathlib import Path

from labkit import spake

EXERCISES = ("weak-password", "strong-password")
WORDS = tuple((Path(__file__).with_name("wordlist.txt")).read_text(encoding="ascii").split())
ITERATIONS = 2000
INFO_LIMIT = 8
GUESS_LIMIT = 128
INPUT_LIMIT = 256
SECRET_LENGTH = 32
PASSWORD_LIMIT = 64
CONTEXT = "crypto-lab-spake-gate challenge"

Balanced = namedtuple("Balanced", "client server w")
Augmented = namedtuple("Augmented", "client server salt w0 l")
Theft = namedtuple("Theft", "balanced augmented")
Logins = namedtuple("Logins", "spake2 spake2plus")
Result = namedtuple("Result", "won title detail")


def register_balanced(password, client, server, salt):
    """What the SPAKE2 server stores: the number w."""
    return Balanced(client, server, spake.spake2_w(password, client, server, salt, ITERATIONS))


def register_augmented(password, client, server, salt):
    """What the SPAKE2+ server stores: the number w0 and the point L = w1 * P."""
    w0, w1 = spake.spake2plus_numbers(password, client, server, salt, ITERATIONS)
    return Augmented(client, server, salt, w0, spake.multiply(spake.P, w1))


def steal_records(exercise):
    """Two new users with new names, salts and passwords, and the two records that were stolen."""
    strong = [secrets.token_urlsafe(15) for _ in range(2)]  # 20 random characters each
    weak = secrets.choice(WORDS)
    return Theft(
        register_balanced(strong[0], f"user-{secrets.token_hex(3)}", "spake2-server", secrets.token_hex(8)),
        register_augmented(
            weak if exercise == "weak-password" else strong[1],
            f"user-{secrets.token_hex(3)}", "spake2plus-server", secrets.token_hex(8),
        ),
    )


def _as_one(arguments):
    """What a method receives, as on the page: one argument as it is, any other number as a list."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


def _fresh_number():
    return 1 + secrets.randbelow(spake.ORDER - 1)


def try_logins(secret, password, theft):
    """Run one real login at each server and say which of them lets the client in."""
    balanced, augmented = theft
    client_w = int.from_bytes(secret, "big") % spake.ORDER
    spake2 = client_w != 0 and spake.same_code(*spake.spake2_login(
        balanced.w, client_w, balanced.client, balanced.server, _fresh_number(), _fresh_number()))
    w0, w1 = spake.spake2plus_numbers(password, augmented.client, augmented.server, augmented.salt, ITERATIONS)
    spake2plus = spake.same_code(*spake.spake2plus_login(
        augmented.w0, augmented.l, w0, w1, CONTEXT, augmented.client, augmented.server, _fresh_number(), _fresh_number()))
    return Logins(spake2, spake2plus)


def judge(secret, password, theft, exercise, guesses):
    """Check one answer with both servers and say in plain words what happened."""
    logins = try_logins(secret, password, theft)
    title = {
        (True, True): "Both servers let you in",
        (True, False): "Only the SPAKE2 server let you in",
        (False, True): "Only the SPAKE2+ server let you in",
        (False, False): "Both servers refused the login",
    }[logins]
    tested = "You tested no guess." if guesses == 0 else f"You tested {guesses} {'guess' if guesses == 1 else 'guesses'} against the SPAKE2+ record."
    first = (
        f"SPAKE2: your 32 bytes logged in as {theft.balanced.client}." if logins.spake2
        else f"SPAKE2: your 32 bytes are not the secret value of {theft.balanced.client}."
    )
    user = theft.augmented.client
    if logins.spake2plus:
        second = f'SPAKE2+: the password "{password}" logged in as {user}.'
    elif exercise == "strong-password":
        second = f'SPAKE2+: "{password}" is not the password of {user}. That password is 20 random characters, so it is not on the list.'
    elif password in WORDS:
        second = f'SPAKE2+: "{password}" is on the list, but it is not the password of {user}.'
    else:
        second = f'SPAKE2+: "{password}" is not on the list, so it is not the password of {user}.'
    return Result(all(logins), title, f"{first} {second} {tested}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, theft=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._theft = theft or steal_records(exercise)
        self._calls = 0
        self._guesses = 0

    def info(self, *arguments):
        """The word list and the two stolen records."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to oracle.info().")
        if _as_one(arguments) not in (None, [], ()):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        balanced, augmented = self._theft
        return {
            "words": list(WORDS),
            "spake2": {
                "client": balanced.client,
                "server": balanced.server,
                "w": balanced.w.to_bytes(32, "big"),
            },
            "spake2plus": {
                "client": augmented.client,
                "server": augmented.server,
                "salt": augmented.salt,
                "iterations": ITERATIONS,
                "w0": augmented.w0.to_bytes(32, "big"),
                "L": spake.encode(augmented.l),
            },
        }

    def pbkdf2(self, *arguments):
        """80 bytes of PBKDF2 output for every byte string in a list. Each one counts as a guess."""
        inputs = _as_one(arguments)
        if not isinstance(inputs, (list, tuple)):
            raise TypeError("oracle.pbkdf2(inputs) needs a list of byte strings, for example oracle.pbkdf2([data]).")
        if not inputs:
            raise ValueError("oracle.pbkdf2(inputs) needs at least one byte string in the list.")
        for index, item in enumerate(inputs):
            if not isinstance(item, bytes):
                raise TypeError(f"oracle.pbkdf2(inputs): item {index} must be bytes. Pack the password with password_input() first.")
            if not 1 <= len(item) <= INPUT_LIMIT:
                raise ValueError(f"oracle.pbkdf2(inputs): item {index} must have 1 to {INPUT_LIMIT} bytes, but it has {len(item)}.")
        self._guesses += len(inputs)
        if self._guesses > GUESS_LIMIT:
            raise RuntimeError(f"Over budget: this game allows {GUESS_LIMIT} guesses in total, and this call brings your total to {self._guesses}.")
        salt = self._theft.augmented.salt.encode("utf-8")
        return [hashlib.pbkdf2_hmac("sha256", item, salt, ITERATIONS, 80) for item in inputs]

    def finish(self, answer):
        if not isinstance(answer, (list, tuple)) or len(answer) != 2:
            raise TypeError("recover(oracle) must return two values: the 32-byte secret of the SPAKE2 client, then the password of the SPAKE2+ user.")
        secret, password = answer
        if not isinstance(secret, bytes):
            raise TypeError("The first value that you return must be bytes: the 32-byte secret of the SPAKE2 client.")
        if len(secret) != SECRET_LENGTH:
            raise ValueError(f"The first value that you return must have exactly {SECRET_LENGTH} bytes, but it has {len(secret)}.")
        if not isinstance(password, str):
            raise TypeError("The second value that you return must be text (str): the password of the SPAKE2+ user.")
        if not 1 <= len(password) <= PASSWORD_LIMIT or not all(" " <= character <= "~" for character in password):
            raise ValueError(f"The password that you return must have 1 to {PASSWORD_LIMIT} characters: English letters, digits, punctuation or spaces.")
        return judge(secret, password, self._theft, self._exercise, self._guesses)


def create_game(exercise):
    return Game(exercise)
