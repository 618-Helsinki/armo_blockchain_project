"""
ECDSA (Elliptic Curve Digital Signature Algorithm), écrit from scratch.

Paramètres publics : courbe E/F_p, point de base G d'ordre premier n.
Clé privée d ∈ [1, n−1], clé publique Q = d·G.

Signature de m :
    z = bits2int(H(m))                (les ⌈log2 n⌉ bits de poids fort)
    k ∈ [1, n−1]                      (nonce, secret et UNIQUE)
    r = x(k·G) mod n                  (recommencer si r = 0)
    s = k⁻¹·(z + r·d) mod n           (recommencer si s = 0)

Vérification de (r, s) :
    w = s⁻¹, u1 = z·w, u2 = r·w mod n
    X = u1·G + u2·Q ;  accepter ssi X ≠ O et x(X) mod n = r

Le nonce k est le point faible du schéma : deux signatures avec le même k,
ou des k partiellement prévisibles, révèlent d. Ce module propose donc :
  - le nonce déterministe de la RFC 6979 (HMAC-DRBG), par défaut ;
  - un nonce aléatoire (CSPRNG) ;
  - un nonce imposé, réservé aux démonstrations d'attaques.

La normalisation « low-s » (s ≤ n/2) supprime la malléabilité (r, n − s).
"""

from __future__ import annotations

import secrets
from typing import Iterator

from .hashing import HASHES, digest, hmac
from .modular import inv_mod, random_scalar
from .weierstrass import WeierstrassCurve


# ---------------------------------------------------------------------------
# Conversions de la RFC 6979 (§2.3)
# ---------------------------------------------------------------------------

def bits2int(b: bytes, qlen: int) -> int:
    """Interprète b comme entier et ne garde que ses qlen bits de poids fort."""
    v = int.from_bytes(b, "big")
    blen = 8 * len(b)
    if blen > qlen:
        v >>= blen - qlen
    return v


def int2octets(x: int, rlen: int) -> bytes:
    return x.to_bytes(rlen, "big")


def bits2octets(b: bytes, q: int) -> bytes:
    qlen = q.bit_length()
    z = bits2int(b, qlen) % q
    return int2octets(z, (qlen + 7) // 8)


def rfc6979_nonces(curve: WeierstrassCurve, d: int, h1: bytes,
                   hash_name: str = "sha256") -> Iterator[int]:
    """
    Générateur des nonces déterministes de la RFC 6979 (§3.2).

    k dépend uniquement de la clé privée et du message : signer deux fois
    le même message redonne la même signature, et deux messages
    différents donnent des k indépendants (sous l'hypothèse que HMAC est
    une fonction pseudo-aléatoire). Aucun aléa n'est requis.
    """
    q = curve.n
    qlen = q.bit_length()
    rlen = (qlen + 7) // 8
    hlen = len(digest(hash_name, b""))
    x = int2octets(d, rlen)
    h = bits2octets(h1, q)

    V = b"\x01" * hlen                                   # étape b
    K = b"\x00" * hlen                                   # étape c
    K = hmac(hash_name, K, V + b"\x00" + x + h)          # étape d
    V = hmac(hash_name, K, V)                            # étape e
    K = hmac(hash_name, K, V + b"\x01" + x + h)          # étape f
    V = hmac(hash_name, K, V)                            # étape g
    while True:                                          # étape h
        T = b""
        while 8 * len(T) < qlen:
            V = hmac(hash_name, K, V)
            T += V
        k = bits2int(T, qlen)
        if 1 <= k < q:
            yield k
        K = hmac(hash_name, K, V + b"\x00")
        V = hmac(hash_name, K, V)


# ---------------------------------------------------------------------------
# Clés
# ---------------------------------------------------------------------------

def generate_private_key(curve: WeierstrassCurve) -> int:
    return random_scalar(curve.n)


def public_key(curve: WeierstrassCurve, d: int):
    """Q = d·G (point affine)."""
    return curve.mul_base(d)


# ---------------------------------------------------------------------------
# Signature et vérification
# ---------------------------------------------------------------------------

def is_low_s(curve: WeierstrassCurve, s: int) -> bool:
    return s <= curve.n // 2


def normalize_s(curve: WeierstrassCurve, r: int, s: int) -> tuple[int, int]:
    """Contre-mesure low-s : remplace s par n − s si s > n/2."""
    return (r, curve.n - s) if s > curve.n // 2 else (r, s)


def sign_digest(curve: WeierstrassCurve, d: int, h: bytes, *,
                hash_name: str = "sha256", nonce: str = "rfc6979",
                k: int | None = None, low_s: bool = True) -> tuple[int, int]:
    """
    Signe l'empreinte h (déjà hachée par hash_name).

    nonce : "rfc6979" (déterministe), "random" (CSPRNG) ; si k est fourni,
            il est utilisé tel quel (démonstrations d'attaques uniquement).
    """
    n = curve.n
    z = bits2int(h, n.bit_length())

    if k is not None:
        candidates: Iterator[int] = iter([k])
    elif nonce == "rfc6979":
        candidates = rfc6979_nonces(curve, d, h, hash_name)
    elif nonce == "random":
        candidates = iter(lambda: 1 + secrets.randbelow(n - 1), None)
    else:
        raise ValueError(f"politique de nonce inconnue : {nonce}")

    for kk in candidates:
        R = curve.mul_base(kk)
        r = R[0] % n
        if r == 0:
            continue
        s = inv_mod(kk, n) * (z + r * d) % n
        if s == 0:
            continue
        return normalize_s(curve, r, s) if low_s else (r, s)
    raise ValueError("le nonce imposé donne r = 0 ou s = 0")


def sign(curve: WeierstrassCurve, d: int, msg: bytes, *,
         hash_name: str = "sha256", **kwargs) -> tuple[int, int]:
    """Hache msg puis le signe (voir sign_digest pour les options)."""
    return sign_digest(curve, d, digest(hash_name, msg),
                       hash_name=hash_name, **kwargs)


def verify_digest(curve: WeierstrassCurve, Q, h: bytes, sig: tuple[int, int],
                  *, require_low_s: bool = False) -> bool:
    """Vérifie (r, s) sur l'empreinte h pour la clé publique Q."""
    r, s = sig
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        return False
    if require_low_s and not is_low_s(curve, s):
        return False
    if Q is None or not curve.contains(Q):
        return False
    z = bits2int(h, n.bit_length())
    w = inv_mod(s, n)
    u1 = z * w % n
    u2 = r * w % n
    X = curve.mul_add(u1, u2, Q)
    if X is None:
        return False
    return X[0] % n == r


def verify(curve: WeierstrassCurve, Q, msg: bytes, sig: tuple[int, int], *,
           hash_name: str = "sha256", require_low_s: bool = False) -> bool:
    return verify_digest(curve, Q, digest(hash_name, msg), sig,
                         require_low_s=require_low_s)


# ---------------------------------------------------------------------------
# Encodages de la signature
# ---------------------------------------------------------------------------

def encode_raw(curve: WeierstrassCurve, r: int, s: int) -> bytes:
    """r ‖ s sur 2 × 32 octets (format compact, 64 octets)."""
    L = (curve.n.bit_length() + 7) // 8
    return r.to_bytes(L, "big") + s.to_bytes(L, "big")


def decode_raw(curve: WeierstrassCurve, data: bytes) -> tuple[int, int]:
    L = (curve.n.bit_length() + 7) // 8
    if len(data) != 2 * L:
        raise ValueError("signature brute de taille invalide")
    return int.from_bytes(data[:L], "big"), int.from_bytes(data[L:], "big")


def _der_int(v: int) -> bytes:
    body = v.to_bytes((v.bit_length() + 8) // 8, "big")   # 0x00 si bit fort à 1
    return b"\x02" + bytes([len(body)]) + body


def encode_der(r: int, s: int) -> bytes:
    """SEQUENCE { INTEGER r, INTEGER s } en DER (70 à 72 octets en général)."""
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def decode_der(data: bytes) -> tuple[int, int]:
    """Décodage DER strict (rejette les encodages non minimaux)."""
    def read_int(buf: bytes, i: int) -> tuple[int, int]:
        if buf[i] != 0x02:
            raise ValueError("INTEGER attendu")
        ln = buf[i + 1]
        body = buf[i + 2:i + 2 + ln]
        if ln == 0 or len(body) != ln:
            raise ValueError("longueur INTEGER invalide")
        if body[0] & 0x80:
            raise ValueError("entier négatif")
        if ln > 1 and body[0] == 0 and not body[1] & 0x80:
            raise ValueError("encodage DER non minimal")
        return int.from_bytes(body, "big"), i + 2 + ln

    if len(data) < 8 or data[0] != 0x30 or data[1] != len(data) - 2:
        raise ValueError("SEQUENCE DER invalide")
    r, i = read_int(data, 2)
    s, i = read_int(data, i)
    if i != len(data):
        raise ValueError("octets superflus après la signature")
    return r, s


__all__ = [
    "bits2int", "rfc6979_nonces", "generate_private_key", "public_key",
    "sign", "sign_digest", "verify", "verify_digest", "is_low_s",
    "normalize_s", "encode_raw", "decode_raw", "encode_der", "decode_der",
    "HASHES",
]
