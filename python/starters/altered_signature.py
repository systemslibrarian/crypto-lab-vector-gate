L = 2**252 + 27742317777372353535851937790883648493  # L from RFC 8032: the order of the base point B


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    message = info["message"]
    signature = info["signature"]  # 64 bytes: R, then S

    R = signature[:32]  # a point on the curve, written as 32 bytes
    S = int.from_bytes(signature[32:], "little")  # a number, lowest byte first
    print("message:", message)
    print("R:", R.hex())
    print("S:", S)

    # TODO: return the same message with different 64 bytes that the verifier with the
    # range rule off still accepts. Write a number S as 32 bytes with S.to_bytes(32, "little").
    # For now this returns the signature you were given, so it wins no game.
    return message, signature
