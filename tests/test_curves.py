"""Lois de groupe, multiplications scalaires et encodages des trois courbes."""

import random

import pytest

from ecchain.crypto.curves import ED25519, P256, SECP256K1, verify_parameters
from ecchain.crypto.edwards import IDENTITY

rng = random.Random(42)


def test_parameters():
    report = verify_parameters()
    assert all(report.values()), [k for k, v in report.items() if not v]


@pytest.mark.parametrize("C", [SECP256K1, P256], ids=lambda c: c.name)
def test_weierstrass_group_axioms(C):
    pts = [C.mul_base(rng.randrange(1, C.n)) for _ in range(3)]
    P, Q, R = pts
    add = C.add_affine
    assert add(P, None) == P and add(None, P) == P                 # neutre
    assert add(P, C.neg(P)) is None                                # opposé
    assert add(P, Q) == add(Q, P)                                  # commutativité
    assert add(add(P, Q), R) == add(P, add(Q, R))                  # associativité
    assert all(C.contains(X) for X in (P, Q, R, add(P, Q), add(P, P)))


@pytest.mark.parametrize("C", [SECP256K1, P256], ids=lambda c: c.name)
def test_weierstrass_scalar_methods_agree(C):
    for _ in range(10):
        k = rng.randrange(1, C.n)
        ref = C.mul_affine(k, C.G)
        assert C.mul(k, C.G) == ref
        assert C.mul_base(k) == ref
        assert C.mul_ladder(k, C.G) == ref
        k2 = rng.randrange(1, C.n)
        Q = C.mul_base(k2)
        assert C.mul_add(k, k2, Q) == C.mul_base(k + k2 * k2)
    assert C.mul(C.n, C.G) is None and C.mul(C.n + 1, C.G) == C.G


@pytest.mark.parametrize("C", [SECP256K1, P256], ids=lambda c: c.name)
def test_sec1_encoding(C):
    for _ in range(10):
        P = C.mul_base(rng.randrange(1, C.n))
        assert C.decode_point(C.encode_point(P)) == P
        assert C.decode_point(C.encode_point(P, compressed=False)) == P
    with pytest.raises(ValueError):
        C.decode_point(b"\x04" + b"\x01" * 64)                     # hors courbe
    with pytest.raises(ValueError):
        C.decode_point(b"\x02" + C.p.to_bytes(32, "big"))           # x ≥ p


def test_edwards_unified_and_complete():
    E = ED25519
    P = E.mul_base(rng.randrange(1, E.L))
    Q = E.mul_base(rng.randrange(1, E.L))
    assert E.equal(E.add(P, P), E.double(P))                      # unifiée
    assert E.equal(E.add(P, IDENTITY), P)                          # neutre sans cas particulier
    assert E.is_identity(E.add(P, E.neg(P)))                       # opposé
    assert E.equal(E.add(P, Q), E.add(Q, P))
    Pa, Qa = E.to_affine(P), E.to_affine(Q)
    assert E.to_affine(E.add(P, Q)) == E.add_affine(Pa, Qa)        # étendu = affine
    assert E.add_affine(Pa, (0, 1)) == Pa


def test_edwards_scalar_methods_agree():
    E = ED25519
    for _ in range(10):
        k = rng.randrange(1, E.L)
        ref = E.mul(k, E.B)
        assert E.equal(E.mul_base(k), ref)
        assert E.equal(E.mul_ladder(k, E.B), ref)
    assert E.is_identity(E.mul(E.L, E.B))


def test_edwards_encoding_strict():
    E = ED25519
    for _ in range(10):
        P = E.mul_base(rng.randrange(1, E.L))
        assert E.equal(E.decode(E.encode(P)), P)
    with pytest.raises(ValueError):                                 # y = p non canonique
        E.decode((E.p).to_bytes(32, "little"))
    with pytest.raises(ValueError):                                 # x = 0 avec bit de signe
        E.decode((1 | 1 << 255).to_bytes(32, "little"))
