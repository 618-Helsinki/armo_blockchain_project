"""
ECDSA : vecteurs de la RFC 6979 (annexe A.2.5, courbe P-256) et propriétés.

Les valeurs ci-dessous sont recopiées du texte de la RFC. La RFC ne
fournit pas de vecteurs pour secp256k1 : on y vérifie l'identité octet
pour octet avec libsecp256k1, qui implémente aussi la RFC 6979.
"""

import random

import pytest

from ecchain.crypto import ecdsa
from ecchain.crypto.curves import P256, SECP256K1
from ecchain.crypto.hashing import digest

X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
UX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
UY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299

# (message, hachage, k, r, s)
RFC6979_P256 = [
    ("sample", "sha1",
     0x882905F1227FD620FBF2ABF21244F0BA83D0DC3A9103DBBEE43A1FB858109DB4,
     0x61340C88C3AAEBEB4F6D667F672CA9759A6CCAA9FA8811313039EE4A35471D32,
     0x6D7F147DAC089441BB2E2FE8F7A3FA264B9C475098FDCF6E00D7C996E1B8B7EB),
    ("sample", "sha224",
     0x103F90EE9DC52E5E7FB5132B7033C63066D194321491862059967C715985D473,
     0x53B2FFF5D1752B2C689DF257C04C40A587FABABB3F6FC2702F1343AF7CA9AA3F,
     0xB9AFB64FDC03DC1A131C7D2386D11E349F070AA432A4ACC918BEA988BF75C74C),
    ("sample", "sha256",
     0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
     0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
     0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    ("sample", "sha384",
     0x09F634B188CEFD98E7EC88B1AA9852D734D0BC272F7D2A47DECC6EBEB375AAD4,
     0x0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719,
     0x4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954),
    ("sample", "sha512",
     0x5FA81C63109BADB88C1F367B47DA606DA28CAD69AA22C4FE6AD7DF73A7173AA5,
     0x8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00,
     0x2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE),
    ("test", "sha1",
     0x8C9520267C55D6B980DF741E56B4ADEE114D84FBFA2E62137954164028632A2E,
     0x0CBCC86FD6ABD1D99E703E1EC50069EE5C0B4BA4B9AC60E409E8EC5910D81A89,
     0x01B9D7B73DFAA60D5651EC4591A0136F87653E0FD780C3B1BC872FFDEAE479B1),
    ("test", "sha224",
     0x669F4426F2688B8BE0DB3A6BD1989BDAEFFF84B649EEB84F3DD26080F667FAA7,
     0xC37EDB6F0AE79D47C3C27E962FA269BB4F441770357E114EE511F662EC34A692,
     0xC820053A05791E521FCAAD6042D40AEA1D6B1A540138558F47D0719800E18F2D),
    ("test", "sha256",
     0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
     0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
     0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
    ("test", "sha384",
     0x16AEFFA357260B04B1DD199693960740066C1A8F3E8EDD79070AA914D361B3B8,
     0x83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6,
     0x8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C),
    ("test", "sha512",
     0x6915D11632ACA3C40D5D51C08DAF9C555933819548784480E93499000D9F0B7F,
     0x461D93F31B6540894788FD206C07CFA0CC35F46FA3C91816FFF1040AD1581A04,
     0x39AF9F15DE0DB8D97E72719C74820D304CE5226E32DEDAE67519E840D1194E55),
]


def test_rfc6979_public_key():
    assert ecdsa.public_key(P256, X) == (UX, UY)


@pytest.mark.parametrize("msg,hname,k,r,s", RFC6979_P256,
                         ids=[f"{m}-{h}" for m, h, *_ in RFC6979_P256])
def test_rfc6979_vectors(msg, hname, k, r, s):
    h = digest(hname, msg.encode())
    assert next(ecdsa.rfc6979_nonces(P256, X, h, hname)) == k
    assert ecdsa.sign(P256, X, msg.encode(), hash_name=hname, low_s=False) == (r, s)
    assert ecdsa.verify(P256, (UX, UY), msg.encode(), (r, s), hash_name=hname)
    assert not ecdsa.verify(P256, (UX, UY), (msg + "!").encode(), (r, s), hash_name=hname)


def test_openssl_der_vectors_agree(vectors_dir=None):
    """Les signatures DER du fichier de tests d'OpenSSL (section P-256) se
    décodent vers les mêmes (r, s) que ceux de la RFC."""
    from conftest import VECTORS
    text = (VECTORS / "openssl_ecdsa_rfc6979.txt").read_text()
    section = text.split("Title = RFC 6979 P-256")[1].split("Title =")[0]
    der = {}
    digest_name = msg = None
    for line in section.splitlines():
        line = line.strip()
        if line.startswith("DigestSign ="):
            digest_name = line.split("=")[1].strip().lower().replace("-", "")
        elif line.startswith("Input ="):
            msg = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("Output =") and digest_name:
            der[(msg, digest_name)] = bytes.fromhex(line.split("=")[1].strip())
            digest_name = None
    assert len(der) == 10
    for msg, hname, _, r, s in RFC6979_P256:
        assert ecdsa.decode_der(der[(msg, hname)]) == (r, s)


rng = random.Random(6979)


def test_secp256k1_sign_verify_and_rejections():
    C = SECP256K1
    d = rng.randrange(1, C.n)
    Q = ecdsa.public_key(C, d)
    msg = b"transaction"
    r, s = ecdsa.sign(C, d, msg)
    assert ecdsa.is_low_s(C, s)
    assert ecdsa.verify(C, Q, msg, (r, s), require_low_s=True)
    assert not ecdsa.verify(C, Q, b"transactioN", (r, s))
    assert not ecdsa.verify(C, ecdsa.public_key(C, d + 1), msg, (r, s))
    for bad in ((0, s), (r, 0), (C.n, s), (r, C.n)):
        assert not ecdsa.verify(C, Q, msg, bad)
    # malléabilité : (r, n - s) valide sauf si low-s est exigé
    assert ecdsa.verify(C, Q, msg, (r, C.n - s))
    assert not ecdsa.verify(C, Q, msg, (r, C.n - s), require_low_s=True)


def test_deterministic_and_random_nonces():
    C = SECP256K1
    d = rng.randrange(1, C.n)
    assert ecdsa.sign(C, d, b"m") == ecdsa.sign(C, d, b"m")
    r1 = ecdsa.sign(C, d, b"m", nonce="random")
    r2 = ecdsa.sign(C, d, b"m", nonce="random")
    assert r1 != r2
    Q = ecdsa.public_key(C, d)
    assert ecdsa.verify(C, Q, b"m", r1) and ecdsa.verify(C, Q, b"m", r2)


def test_der_roundtrip_and_strictness():
    for _ in range(50):
        r, s = rng.randrange(1, SECP256K1.n), rng.randrange(1, SECP256K1.n)
        enc = ecdsa.encode_der(r, s)
        assert 8 <= len(enc) <= 72 and ecdsa.decode_der(enc) == (r, s)
    with pytest.raises(ValueError):
        ecdsa.decode_der(bytes.fromhex("3008020200010202000101"))   # non minimal


def test_secp256k1_byte_identical_to_libsecp256k1():
    coincurve = pytest.importorskip("coincurve")
    C = SECP256K1
    for _ in range(100):
        sk = rng.randbytes(32)
        if not 0 < int.from_bytes(sk, "big") < C.n:
            continue
        msg = rng.randbytes(rng.randrange(0, 200))
        der = coincurve.PrivateKey(sk).sign(msg)
        assert ecdsa.sign(C, int.from_bytes(sk, "big"), msg) == ecdsa.decode_der(der)
