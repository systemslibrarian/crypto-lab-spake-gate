# The number of points in the P-256 group. Registration reduces its numbers modulo this one.
GROUP_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def password_input(password: str, client: str, server: str) -> bytes:
    """The bytes that registration gives to PBKDF2: each part after its length (8 bytes, little-endian)."""
    data = b""
    for part in (password, client, server):
        raw = part.encode("utf-8")
        data += len(raw).to_bytes(8, "little") + raw
    return data


def recover(oracle) -> tuple[bytes, str]:
    info = oracle.info()
    for name in ("spake2", "spake2plus"):
        print("Stolen record:", name)
        for key, value in info[name].items():
            print("   ", key, "=", value.hex() if isinstance(value, bytes) else value)
    print("The list has", len(info["words"]), "passwords:", info["words"][:5], "...")

    # TODO: replace these two values so that both servers let you in.
    # The text about this exercise (on the page, or in README.md of the kit) says how
    # registration makes w0 and w1 from the password.
    secret = bytes(32)  # the secret value that the SPAKE2 client uses
    password = "not found"  # the password of the SPAKE2+ user
    return secret, password
