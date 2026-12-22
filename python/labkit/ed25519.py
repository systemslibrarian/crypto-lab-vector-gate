"""Ed25519 written to be read. For this classroom game only.

It is slow, it does not protect secrets, and it is not a signing library. The kit's tests compare
it with the published values of RFC 8032 section 7.1 and with signatures made by OpenSSL.
"""

import hashlib

P = 2**255 - 19  # coordinates are numbers modulo P
L = 2**252 + 27742317777372353535851937790883648493  # the order of the base point B
D = -121665 * pow(121666, -1, P) % P
ROOT_OF_MINUS_ONE = pow(2, (P - 1) // 4, P)

# A point is (X, Y, Z, T) with x = X/Z, y = Y/Z and x*y = T/Z ("extended coordinates").
ZERO = (0, 1, 1, 0)  # the zero point: adding it changes nothing


def add(one, two):
    """Add two points (RFC 8032 section 5.1.4)."""
    (x1, y1, z1, t1), (x2, y2, z2, t2) = one, two
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * D * t1 * t2 % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def multiply(number, point):
    """Add a point to itself `number` times, by doubling and adding. The number is not reduced."""
    total = ZERO
    while number:
        if number & 1:
            total = add(total, point)
        point = add(point, point)
        number >>= 1
    return total


def same(one, two):
    """True when two points are equal: x1/z1 = x2/z2 and y1/z1 = y2/z2."""
    (x1, y1, z1, _), (x2, y2, z2, _) = one, two
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def encode(point):
    """32 bytes: y with the lowest byte first, and the last bit of x in the highest bit."""
    x, y, z, _ = point
    inverse = pow(z, -1, P)
    x, y = x * inverse % P, y * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def decode(data):
    """Read 32 bytes as a point (RFC 8032 section 5.1.3). Return None when they are not one.

    Only one spelling of each point is accepted: y must be smaller than P, and x = 0 must come
    with the sign bit 0.
    """
    if len(data) != 32:
        return None
    number = int.from_bytes(data, "little")
    sign, y = number >> 255, number & (2**255 - 1)
    if y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if x * x % P != square:
        x = x * ROOT_OF_MINUS_ONE % P
    if x * x % P != square:
        return None
    if x == 0 and sign == 1:
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = decode(bytes.fromhex("58" + 31 * "66"))  # the base point B


def _number(data):
    return int.from_bytes(data, "little")


def _secret(seed):
    """The secret number a and the second half of SHA-512(seed) (RFC 8032 section 5.1.5)."""
    digest = hashlib.sha512(seed).digest()
    a = _number(digest[:32])
    a &= 2**254 - 8  # clear the lowest three bits and the highest bit
    a |= 2**254  # set the second highest bit
    return a, digest[32:]


def public_key(seed):
    """The 32-byte public key A = [a]B for a 32-byte private key."""
    return encode(multiply(_secret(seed)[0], BASE))


def sign(seed, message):
    """The 64-byte signature R + S of a message (RFC 8032 section 5.1.6). The same input always
    gives the same signature."""
    a, prefix = _secret(seed)
    r = _number(hashlib.sha512(prefix + message).digest()) % L
    R = encode(multiply(r, BASE))
    k = _number(hashlib.sha512(R + public_key(seed) + message).digest()) % L
    return R + ((r + k * a) % L).to_bytes(32, "little")
