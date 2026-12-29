"""
Ed25519 : vecteurs de la RFC 8032 (§7.1) et 1 024 vecteurs de sign.input.
"""

import hashlib

import pytest

from conftest import VECTORS
from ecchain.crypto import eddsa
from ecchain.crypto.curves import ED25519 as C


def _sign_input():
    rows = []
    for line in (VECTORS / "ed25519_sign.input").read_text().splitlines():
        sk_pk, pk, msg, sig_msg, _ = line.split(":")
        rows.append((bytes.fromhex(sk_pk[:64]), bytes.fromhex(pk),
                     bytes.fromhex(msg), bytes.fromhex(sig_msg[:128])))
    return rows


SIGN_INPUT = _sign_input()

# TEST 1, 2, 3 et 1024 de la RFC = lignes 1, 2, 3 et 1024 de sign.input.
# Les clés et signatures ci-dessous sont recopiées de la RFC 8032.
RFC_TESTS = {
    "TEST 1": (0, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
               "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
               "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
               "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    "TEST 2": (1, "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
               "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
               "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
               "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    "TEST 3": (2, "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
               "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
               "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
               "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    "TEST 1024": (1023, "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
                  "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
                  "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
                  "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"),
}

SHA_ABC = ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
           "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
           "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
           "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
           "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
           "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704")


@pytest.mark.parametrize("name", list(RFC_TESTS))
def test_rfc8032_vectors(name):
    line, sk, pk, sig = RFC_TESTS[name]
    sk, pk, sig = bytes.fromhex(sk), bytes.fromhex(pk), bytes.fromhex(sig)
    _, _, msg, _ = SIGN_INPUT[line]
    assert SIGN_INPUT[line][0] == sk and SIGN_INPUT[line][1] == pk
    assert eddsa.public_key(sk) == pk
    assert eddsa.sign(sk, msg) == sig
    assert eddsa.verify(pk, msg, sig)
    assert eddsa.verify(pk, msg, sig, cofactored=False)


def test_rfc8032_sha_abc():
    sk, pk, msg, sig = map(bytes.fromhex, SHA_ABC)
    assert msg == hashlib.sha512(b"abc").digest()
    assert eddsa.public_key(sk) == pk
    assert eddsa.sign(sk, msg) == sig
    assert eddsa.verify(pk, msg, sig)


@pytest.mark.slow
def test_all_1024_sign_input_vectors():
    for i, (sk, pk, msg, sig) in enumerate(SIGN_INPUT):
        assert eddsa.public_key(sk) == pk, i
        assert eddsa.sign(sk, msg) == sig, i
        assert eddsa.verify(pk, msg, sig), i


def test_rejections():
    sk, pk, msg, sig = SIGN_INPUT[5]
    S = int.from_bytes(sig[32:], "little")
    bad_s = sig[:32] + (S + eddsa.L).to_bytes(32, "little")
    assert not eddsa.verify(pk, msg, bad_s)                       # S ≥ L
    assert eddsa.verify(pk, msg, bad_s, check_s_range=False)      # (malléable sinon)
    assert not eddsa.verify(pk, msg + b"x", sig)
    flipped = bytes([sig[0] ^ 1]) + sig[1:]
    assert not eddsa.verify(pk, msg, flipped)
    assert not eddsa.verify(pk[:31], msg, sig)
    non_canonical = (C.p + 1).to_bytes(32, "little")             # y = p + 1
    assert not eddsa.verify(non_canonical, msg, sig)
    identity = C.encode((0, 1, 1, 0))
    assert not eddsa.verify(identity, msg, sig)                   # petit ordre


def test_clamping():
    for _ in range(20):
        a, _ = eddsa.expand_secret(bytes(range(32)) if _ == 0 else hashlib.sha256(bytes([_])).digest())
        assert a % 8 == 0 and a >> 254 == 1 and a < 2**255
