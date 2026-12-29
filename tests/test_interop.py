"""Interopérabilité avec les bibliothèques de référence."""

import os

import pytest

from ecchain.crypto.schemes import (SCHEMES, CoincurveECDSA, NaClEd25519,
                                    OpenSSLEd25519, PythonEcdsaECDSA,
                                    ScratchECDSA, ScratchEd25519,
                                    all_implementations)

IMPLS = all_implementations()
PAIRS = [(a, b) for a in IMPLS for b in IMPLS if a.scheme == b.scheme]


@pytest.mark.parametrize("signer,verifier", PAIRS,
                         ids=[f"{a.scheme}:{a.implementation}->{b.implementation}" for a, b in PAIRS])
def test_cross_verification(signer, verifier):
    for i in range(5):
        sk, pk = signer.generate_keypair()
        assert verifier.public_key(sk) == pk
        msg = os.urandom(i * 31)
        sig = signer.sign(sk, msg)
        assert len(sig) == 64 and len(pk) == signer.public_key_size
        assert verifier.verify(pk, msg, sig)
        assert not verifier.verify(pk, msg + b"\x00", sig)


def test_deterministic_signatures_identical():
    pytest.importorskip("coincurve")
    pytest.importorskip("nacl")
    s, c, p = ScratchECDSA(), CoincurveECDSA(), PythonEcdsaECDSA()
    for _ in range(20):
        sk, _ = s.generate_keypair()
        m = os.urandom(50)
        assert s.sign(sk, m) == c.sign(sk, m) == p.sign(sk, m)
    e, n, o = ScratchEd25519(), NaClEd25519(), OpenSSLEd25519()
    for _ in range(20):
        sk, m = os.urandom(32), os.urandom(50)
        assert e.sign(sk, m) == n.sign(sk, m) == o.sign(sk, m)


def test_every_scheme_has_a_reference():
    assert {i.scheme for i in IMPLS if "scratch" not in i.implementation} == set(SCHEMES)
