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

    # SPAKE2: the server stores w, and w is all that the client needs. Use it as it is.
    secret = info["spake2"]["w"]

    # SPAKE2+: the client also needs w1, and the record has only the point L = w1 * P.
    # So find the password. The client can make w0 and w1 from it.
    password = find_password(oracle, info["words"], info["spake2plus"])
    return secret, password
