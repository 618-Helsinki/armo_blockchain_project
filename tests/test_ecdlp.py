"""Logarithme discret sur courbes jouets."""

import random

import pytest

from ecchain.crypto.ecdlp import bsgs, pollard_rho, toy_curve
from ecchain.crypto.modular import is_probable_prime


@pytest.mark.parametrize("bits", [16, 20, 24])
def test_toy_curve_has_prime_order(bits):
    C = toy_curve(bits)
    assert C.a == 0 and is_probable_prime(C.n) and C.contains(C.G)
    assert C.mul(C.n, C.G) is None
    assert (C.n - (C.p + 1)) ** 2 <= 4 * C.p          # Hasse


@pytest.mark.parametrize("bits", [16, 20, 24])
def test_bsgs_and_rho_recover_secret(bits):
    C = toy_curve(bits)
    rng = random.Random(bits)
    for _ in range(3):
        k = rng.randrange(1, C.n)
        Q = C.mul(k, C.G)
        assert bsgs(C, C.G, Q, C.n)[0] == k
        assert pollard_rho(C, C.G, Q, C.n, seed=rng.randrange(10**6))[0] == k
