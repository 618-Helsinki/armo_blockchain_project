"""
Paramètres des courbes utilisées par le projet.

- secp256k1 (SEC 2) : courbe de Bitcoin et d'Ethereum, utilisée pour ECDSA.
- P-256 / secp256r1 (FIPS 186) : utilisée UNIQUEMENT pour rejouer les
  vecteurs de test de la RFC 6979, qui ne couvrent pas secp256k1.
- Ed25519 (RFC 8032 / RFC 7748) : utilisée pour EdDSA.

verify_parameters() contrôle, au chargement des tests, que les constantes
sont cohérentes : primalité de p et de l'ordre, point de base sur la
courbe, ordre du point de base.
"""

from __future__ import annotations

from .edwards import TwistedEdwardsCurve
from .modular import inv_mod, is_probable_prime, legendre
from .weierstrass import WeierstrassCurve

# --- secp256k1 : y² = x³ + 7 -------------------------------------------------
SECP256K1 = WeierstrassCurve(
    name="secp256k1",
    p=2**256 - 2**32 - 977,
    a=0,
    b=7,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
)

# --- P-256 : y² = x³ − 3x + b ------------------------------------------------
P256 = WeierstrassCurve(
    name="P-256",
    p=2**256 - 2**224 + 2**192 + 2**96 - 1,
    a=-3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)

# --- Ed25519 : −x² + y² = 1 + d·x²y² ----------------------------------------
_P25519 = 2**255 - 19
ED25519 = TwistedEdwardsCurve(
    name="Ed25519",
    p=_P25519,
    d=-121665 * inv_mod(121666, _P25519) % _P25519,
    bx=15112221349535400772501151409588531511454012693041857206046113283949847762202,
    by=46316835694926478169428394003475163141307993866256225615783033603165251855960,
    L=2**252 + 27742317777372353535851937790883648493,
    h=8,
)


def verify_parameters() -> dict[str, bool]:
    """Contrôles de cohérence des paramètres ; renvoie un rapport nommé."""
    report: dict[str, bool] = {}
    for c in (SECP256K1, P256):
        report[f"{c.name}: p premier"] = is_probable_prime(c.p)
        report[f"{c.name}: n premier"] = is_probable_prime(c.n)
        report[f"{c.name}: G sur la courbe"] = c.contains(c.G)
        report[f"{c.name}: n·G = O"] = c.mul(c.n, c.G) is None
        # Borne de Hasse : |#E − (p + 1)| ≤ 2√p  avec #E = h·n
        report[f"{c.name}: borne de Hasse"] = (c.h * c.n - (c.p + 1)) ** 2 <= 4 * c.p
    e = ED25519
    report["Ed25519: p premier"] = is_probable_prime(e.p)
    report["Ed25519: L premier"] = is_probable_prime(e.L)
    report["Ed25519: B sur la courbe"] = e.contains_affine(e.B_affine)
    report["Ed25519: L·B = neutre"] = e.is_identity(e.mul(e.L, e.B))
    report["Ed25519: y(B) = 4/5"] = e.B_affine[1] == 4 * inv_mod(5, e.p) % e.p
    report["Ed25519: d non carré"] = legendre(e.d, e.p) == -1
    report["Ed25519: −1 carré (a = −1)"] = legendre(e.p - 1, e.p) == 1
    return report
