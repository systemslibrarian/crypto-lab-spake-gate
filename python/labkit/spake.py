"""SPAKE2 (RFC 9382) and SPAKE2+ (RFC 9383) logins over P-256, written in plain Python.

This file is for this classroom game only. It is slow, and its running time depends on the secret
numbers. Real software needs a reviewed library. The tests of this kit compare it with the examples
printed in RFC 9382, Appendix B, and RFC 9383, Appendix C.

"client" is the side that proves the password, and "server" is the side that stores the record.
The RFCs call them A and B, or Prover and Verifier.
"""

import hashlib
import hmac
from collections import namedtuple

# The curve P-256: y^2 = x^3 - 3x + b over the numbers modulo FIELD. Its group has ORDER points.
FIELD = 2**256 - 2**224 + 2**192 + 2**96 - 1
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
CURVE_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
# The two public mask points of both RFCs: the x coordinate, and whether y is odd.
M_COMPRESSED = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
N_COMPRESSED = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"

Spake2Login = namedtuple("Spake2Login", "share_a share_b transcript confirm_a")
Spake2PlusLogin = namedtuple("Spake2PlusLogin", "share_p share_v transcript confirm_p")


# ---- Points. None stands for the neutral point. ----


def add(first, second):
    if first is None or second is None:
        return first or second
    (x1, y1), (x2, y2) = first, second
    if x1 == x2 and (y1 + y2) % FIELD == 0:
        return None
    if first == second:
        slope = 3 * (x1 * x1 - 1) * pow(2 * y1, -1, FIELD) % FIELD
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, FIELD) % FIELD
    x = (slope * slope - x1 - x2) % FIELD
    return x, (slope * (x1 - x) - y1) % FIELD


def subtract(first, second):
    return add(first, None if second is None else (second[0], -second[1] % FIELD))


def multiply(point, scalar):
    total = None
    for bit in bin(scalar % ORDER)[2:]:
        total = add(total, total)
        if bit == "1":
            total = add(total, point)
    return total


def encode(point):
    """65 bytes: 4, then x, then y."""
    if point is None:
        raise ValueError("the neutral point has no 65-byte form")
    return b"\x04" + point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def _decompress(text):
    data = bytes.fromhex(text)
    x = int.from_bytes(data[1:], "big")
    y = pow(x**3 - 3 * x + CURVE_B, (FIELD + 1) // 4, FIELD)
    return x, y if y % 2 == data[0] % 2 else FIELD - y


M, N = _decompress(M_COMPRESSED), _decompress(N_COMPRESSED)


# ---- Registration ----


def pack(*parts):
    """Join parts, each one after its length as 8 bytes, little-endian."""
    data = b""
    for part in parts:
        part = part.encode("utf-8") if isinstance(part, str) else part
        data += len(part).to_bytes(8, "little") + part
    return data


def spake2_w(password, client, server, salt, iterations):
    """The number w. The client computes it from the password, and the server stores it."""
    raw = hashlib.pbkdf2_hmac("sha256", pack(password, client, server), salt.encode("utf-8"), iterations, 48)
    return int.from_bytes(raw, "big") % ORDER


def spake2plus_numbers(password, client, server, salt, iterations):
    """The numbers w0 and w1. The client uses both. The server stores w0 and the point w1 * P."""
    raw = hashlib.pbkdf2_hmac("sha256", pack(password, client, server), salt.encode("utf-8"), iterations, 80)
    return int.from_bytes(raw[:40], "big") % ORDER, int.from_bytes(raw[40:], "big") % ORDER


# ---- One login: what the client sends, and what the server expects ----


def _hkdf(key, label, length):
    """HKDF-SHA-256 with an empty salt, for at most 64 bytes."""
    prk = hmac.new(bytes(32), key, hashlib.sha256).digest()
    first = hmac.new(prk, label + b"\x01", hashlib.sha256).digest()
    return (first + hmac.new(prk, first + label + b"\x02", hashlib.sha256).digest())[:length]


def _spake2_side(client, server, share_a, share_b, shared, w):
    transcript = pack(client, server, encode(share_a), encode(share_b), encode(shared), w.to_bytes(32, "big"))
    confirm_key = _hkdf(hashlib.sha256(transcript).digest()[16:], b"ConfirmationKeys", 32)[:16]
    return Spake2Login(share_a, share_b, transcript, hmac.new(confirm_key, transcript, hashlib.sha256).digest())


def spake2_login(stored_w, client_w, client, server, x, y):
    """Run both sides. Return the client's view and the server's view of the login."""
    share_a = add(multiply(P, x), multiply(M, client_w))
    share_b = add(multiply(P, y), multiply(N, stored_w))
    seen_by_client = multiply(subtract(share_b, multiply(N, client_w)), x)
    seen_by_server = multiply(subtract(share_a, multiply(M, stored_w)), y)
    return (
        _spake2_side(client, server, share_a, share_b, seen_by_client, client_w),
        _spake2_side(client, server, share_a, share_b, seen_by_server, stored_w),
    )


def _spake2plus_side(context, client, server, share_p, share_v, z, v, w0):
    points = [encode(point) for point in (M, N, share_p, share_v, z, v)]
    transcript = pack(context, client, server, *points, w0.to_bytes(32, "big"))
    confirm_key = _hkdf(hashlib.sha256(transcript).digest(), b"ConfirmationKeys", 64)[:32]
    confirm_p = hmac.new(confirm_key, encode(share_v), hashlib.sha256).digest()
    return Spake2PlusLogin(share_p, share_v, transcript, confirm_p)


def spake2plus_login(stored_w0, stored_l, client_w0, client_w1, context, client, server, x, y):
    """Run both sides. The server uses w0 and L, and the client uses w0 and w1."""
    share_p = add(multiply(P, x), multiply(M, client_w0))
    share_v = add(multiply(P, y), multiply(N, stored_w0))
    open_v = subtract(share_v, multiply(N, client_w0))
    open_p = subtract(share_p, multiply(M, stored_w0))
    return (
        _spake2plus_side(context, client, server, share_p, share_v, multiply(open_v, x), multiply(open_v, client_w1), client_w0),
        _spake2plus_side(context, client, server, share_p, share_v, multiply(open_p, y), multiply(stored_l, y), stored_w0),
    )


def same_code(client_view, server_view):
    """The server lets the client in when the confirmation code is the one that it expects."""
    return hmac.compare_digest(client_view[-1], server_view[-1])
