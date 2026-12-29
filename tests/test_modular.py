"""Arithmétique modulaire et HMAC."""

import hmac as std_hmac
import random

import pytest

from ecchain.crypto.hashing import hmac
from ecchain.crypto.modular import (egcd, inv_mod, is_probable_prime, legendre,
                                    pow_mod, sqrt_mod)

P_SECP = 2**256 - 2**32 - 977
P_25519 = 2**255 - 19
rng = random.Random(2026)


def test_egcd_bezout():
    for _ in range(200):
        a, b = rng.getrandbits(256), rng.getrandbits(200) + 1
        g, u, v = egcd(a, b)
        assert u * a + v * b == g
        assert a % g == 0 and b % g == 0


@pytest.mark.parametrize("p", [P_SECP, P_25519, 101, 65537])
def test_inverse(p):
    for _ in range(100):
        a = rng.randrange(1, p)
        assert a * inv_mod(a, p) % p == 1


def test_inverse_of_zero_raises():
    with pytest.raises(ZeroDivisionError):
        inv_mod(0, 97)
    with pytest.raises(ZeroDivisionError):
        inv_mod(6, 9)


def test_square_and_multiply_matches_builtin():
    for _ in range(200):
        b, e, m = rng.getrandbits(256), rng.getrandbits(256), rng.getrandbits(256) | 1
        assert pow_mod(b, e, m) == pow(b, e, m)
    assert pow_mod(3, -1, 7) == 5


@pytest.mark.parametrize("p", [P_SECP, P_25519, 7340033, 1000000009, 13])
def test_sqrt_and_legendre(p):
    # 7340033 = 7·2^20 + 1 force le chemin Tonelli-Shanks
    squares = 0
    for _ in range(60):
        a = rng.randrange(1, p)
        r = sqrt_mod(a, p)
        assert (r is not None) == (legendre(a, p) == 1)
        if r is not None:
            assert r * r % p == a
            squares += 1
    assert squares > 0


def test_miller_rabin():
    assert all(is_probable_prime(p) for p in (2, 3, 5, P_SECP, P_25519, 2**127 - 1))
    carmichael = (561, 1105, 1729, 2465, 2821, 6601, 8911)
    assert not any(is_probable_prime(c) for c in carmichael)
    assert not is_probable_prime(P_SECP * P_25519)


@pytest.mark.parametrize("name", ["sha1", "sha224", "sha256", "sha384", "sha512"])
def test_hmac_matches_stdlib(name):
    for klen in (0, 16, 64, 65, 128, 200):
        key, msg = rng.randbytes(klen), rng.randbytes(77)
        assert hmac(name, key, msg) == std_hmac.new(key, msg, name).digest()
