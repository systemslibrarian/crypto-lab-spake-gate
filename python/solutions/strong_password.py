GROUP_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def password_input(password: str, client: str, server: str) -> bytes:
    data = b""
    for part in (password, client, server):
        raw = part.encode("utf-8")
        data += len(raw).to_bytes(8, "little") + raw
    return data


def find_password(oracle, words, record) -> str:
    """Do the first step of registration for every word, and compare with the stolen w0."""
    stolen_w0 = int.from_bytes(record["w0"], "big")
    inputs = [password_input(word, record["client"], record["server"]) for word in words]
    for word, output in zip(words, oracle.pbkdf2(inputs)):
        # The first 40 of the 80 bytes become w0. The last 40 bytes would become w1.
        if int.from_bytes(output[:40], "big") % GROUP_ORDER == stolen_w0:
            return word
    return "not found"


def recover(oracle) -> tuple[bytes, str]:
    info = oracle.info()

    # SPAKE2: a strong password changes nothing here. The stolen w still logs in.
    secret = info["spake2"]["w"]

    # SPAKE2+: the search tests every word, but this password is not on the list.
    # Without the password there is no w1, so this login fails.
    password = find_password(oracle, info["words"], info["spake2plus"])
    return secret, password
