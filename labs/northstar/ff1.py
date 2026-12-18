"""FF1 format-preserving encryption (NIST SP 800-38G).

Encrypts a string of digits into another string of digits of the same
length, so a 16-digit card number stays a 16-digit card number.

TOY -- a direct, unoptimised reading of the standard for study. Use a
validated implementation in production. FF1 is only safe when the
number of possible inputs (radix ** length) is large: NIST's 2025
draft revision of SP 800-38G raises the minimum domain size and drops
the FF3 method entirely.
"""

import math
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers import modes


def _num(digits, radix):
    n = 0
    for d in digits:
        n = n * radix + d
    return n


def _str(x, radix, length):
    out = []
    for _ in range(length):
        out.append(x % radix)
        x //= radix
    return out[::-1]


def _aes_ecb(key, block):
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def _prf(key, data):
    """CBC-MAC with a zero IV: the last block of AES-CBC(data)."""
    y = bytes(16)
    for i in range(0, len(data), 16):
        y = _aes_ecb(
            key, bytes(a ^ b for a, b in zip(y, data[i : i + 16]))
        )
    return y


def _ff1(key, tweak, digits, radix, decrypt):
    n, t = len(digits), len(tweak)
    u, v = n // 2, n - n // 2
    a, b_ = digits[:u], digits[u:]
    b = math.ceil(math.ceil(v * math.log2(radix)) / 8)
    d = 4 * math.ceil(b / 4) + 4
    p = (
        bytes([1, 2, 1])
        + radix.to_bytes(3, "big")
        + bytes([10])
        + bytes([u % 256])
        + n.to_bytes(4, "big")
        + t.to_bytes(4, "big")
    )
    rounds = range(9, -1, -1) if decrypt else range(10)
    for i in rounds:
        m = u if i % 2 == 0 else v
        # encryption feeds B into the round function; decryption, A
        numb = _num(a if decrypt else b_, radix)
        q = (
            tweak
            + bytes((-t - b - 1) % 16)
            + bytes([i])
            + numb.to_bytes(b, "big")
        )
        r = _prf(key, p + q)
        s = r
        j = 1
        while len(s) < d:
            s += _aes_ecb(
                key,
                bytes(x ^ y for x, y in zip(r, j.to_bytes(16, "big"))),
            )
            j += 1
        y = int.from_bytes(s[:d], "big")
        if decrypt:
            c = (_num(b_, radix) - y) % (radix**m)
            b_, a = a, _str(c, radix, m)
        else:
            c = (_num(a, radix) + y) % (radix**m)
            a, b_ = b_, _str(c, radix, m)
    return a + b_


MIN_DOMAIN = 1_000_000  # NIST SP 800-38G recommends at least this


def _check_domain(text, radix):
    if radix ** len(text) < MIN_DOMAIN:
        raise ValueError("domain too small for FF1")


def encrypt(key, tweak, text, radix=10):
    _check_domain(text, radix)
    out = _ff1(key, tweak, [int(c) for c in text], radix, False)
    return "".join(str(d) for d in out)


def decrypt(key, tweak, text, radix=10):
    _check_domain(text, radix)
    out = _ff1(key, tweak, [int(c) for c in text], radix, True)
    return "".join(str(d) for d in out)
