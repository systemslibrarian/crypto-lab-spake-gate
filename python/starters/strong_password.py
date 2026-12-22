def recover(oracle) -> tuple[bytes, str]:
    info = oracle.info()
    for name in ("spake2", "spake2plus"):
        print("Stolen record:", name)
        for key, value in info[name].items():
            print("   ", key, "=", value.hex() if isinstance(value, bytes) else value)

    # TODO: first write down which logins will still work when no password is on the list.
    # Then replace this whole program with your program from the first exercise, and run it.
    return bytes(32), "not found"
