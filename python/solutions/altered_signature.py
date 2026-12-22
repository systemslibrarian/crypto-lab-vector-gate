L = 2**252 + 27742317777372353535851937790883648493  # L from RFC 8032: the order of the base point B


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    message = info["message"]
    signature = info["signature"]

    # The two halves: R is a point, S is a number with its lowest byte first.
    R = signature[:32]
    S = int.from_bytes(signature[32:], "little")

    # L times the base point B is the zero point, so [S + L]B is the same point as [S]B.
    # R, the key and the message stay the same, so k stays the same too,
    # and the check [S]B = R + [k]A still holds.
    new_S = S + L

    # S + L is smaller than 2**254, so it still fits in 32 bytes.
    # Only the range rule, S < L, can see the difference.
    return message, R + new_S.to_bytes(32, "little")
