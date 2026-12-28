"""
Ed25519 (EdDSA sur la courbe d'Edwards tordue edwards25519), selon la RFC 8032.

Clé secrète : 32 octets aléatoires sk.
    h = SHA-512(sk) ;  a = clamp(h[0:32]) ;  prefix = h[32:64]
    clé publique A = [a]B, encodée sur 32 octets

clamp() met à 0 les trois bits de poids faible (a est multiple du
cofacteur 8, ce qui neutralise les composantes de petit ordre), met à 0
le bit 255 et à 1 le bit 254 (longueur fixe du scalaire).

Signature de M :
    r = SHA-512(prefix ‖ M) mod L       ← nonce DÉTERMINISTE
    R = [r]B
    k = SHA-512(enc(R) ‖ enc(A) ‖ M) mod L
    S = (r + k·a) mod L
    signature = enc(R) ‖ enc_LE(S)      (64 octets)

Vérification : décoder R et A, refuser S ≥ L, puis tester
    [8][S]B = [8]R + [8][k]A    (équation « cofactorisée », RFC 8032 §5.1.7)
ou, en mode « sans cofacteur », [S]B = R + [k]A.

Le nonce r est dérivé du secret et du message : aucune défaillance du
générateur aléatoire ne peut provoquer la réutilisation d'un nonce pour
deux messages différents.
"""

from __future__ import annotations

import secrets
from functools import lru_cache

from .curves import ED25519
from .hashing import sha512

CURVE = ED25519
L = ED25519.L


def clamp(h32: bytes) -> int:
    a = int.from_bytes(h32, "little")
    a &= (1 << 254) - 8          # bits 0, 1, 2 et 255 à zéro
    a |= 1 << 254                # bit 254 à un
    return a


def expand_secret(sk: bytes) -> tuple[int, bytes]:
    """Dérive (scalaire a, préfixe de nonce) de la clé secrète."""
    if len(sk) != 32:
        raise ValueError("une clé secrète Ed25519 fait 32 octets")
    h = sha512(sk)
    return clamp(h[:32]), h[32:]


def generate_secret() -> bytes:
    return secrets.token_bytes(32)


def public_key(sk: bytes) -> bytes:
    a, _ = expand_secret(sk)
    return CURVE.encode(CURVE.mul_base(a))


def _h_int(data: bytes) -> int:
    return int.from_bytes(sha512(data), "little") % L


@lru_cache(maxsize=1024)
def _signing_material(sk: bytes) -> tuple[int, bytes, bytes]:
    """(a, prefix, enc(A)) dérivés de sk ; mis en cache comme le ferait un
    objet « clé de signature » (libsodium stocke de même sk ‖ A)."""
    a, prefix = expand_secret(sk)
    return a, prefix, CURVE.encode(CURVE.mul_base(a))


def sign(sk: bytes, msg: bytes) -> bytes:
    """
    Signature Ed25519. La clé publique est TOUJOURS dérivée de sk : accepter
    une clé publique fournie par l'appelant ouvrirait la porte à l'attaque
    « double public key » (voir attacks/eddsa_misuse.py).
    """
    a, prefix, A = _signing_material(bytes(sk))
    r = _h_int(prefix + msg)
    R = CURVE.encode(CURVE.mul_base(r))
    k = _h_int(R + A + msg)
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def verify(pk: bytes, msg: bytes, sig: bytes, *, cofactored: bool = True,
           reject_small_order: bool = True, check_s_range: bool = True) -> bool:
    """
    Vérifie une signature Ed25519.

    cofactored         : équation [8][S]B = [8]R + [8][k]A (recommandée
                         par la RFC 8032) ; sinon [S]B = R + [k]A.
    reject_small_order : refuse A ou R de petit ordre (comme libsodium).
    check_s_range      : refuse S ≥ L (obligatoire selon la RFC 8032 ;
                         désactivable uniquement pour la démonstration de
                         malléabilité).
    """
    if len(sig) != 64 or len(pk) != 32:
        return False
    R_bytes, S = sig[:32], int.from_bytes(sig[32:], "little")
    if check_s_range and S >= L:
        return False
    try:
        A = CURVE.decode(pk)
        R = CURVE.decode(R_bytes)
    except ValueError:
        return False
    if reject_small_order and (CURVE.is_small_order(A) or CURVE.is_small_order(R)):
        return False
    k = _h_int(R_bytes + pk + msg)
    # X = [S]B − [k]A, calculé en un seul passage (Shamir) ; on teste X = R.
    X = CURVE.mul_add(S, CURVE.B, k, CURVE.neg(A))
    if cofactored:
        diff = CURVE.add(X, CURVE.neg(R))
        return CURVE.is_identity(CURVE.mul_by_cofactor(diff))
    return CURVE.equal(X, R)
