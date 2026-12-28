"""
Fonctions de hachage et HMAC.

SHA-256 et SHA-512 proviennent de hashlib : le sujet porte sur les
courbes elliptiques, et une réimplémentation en Python pur ralentirait la
preuve de travail d'un facteur 100 sans rien apporter à l'analyse.
HMAC (RFC 2104), en revanche, est réécrit ici car il est au cœur de la
génération déterministe des nonces ECDSA (RFC 6979).
"""

from __future__ import annotations

import hashlib

# nom -> (constructeur, taille de bloc en octets)
HASHES = {
    "sha1": (hashlib.sha1, 64),
    "sha224": (hashlib.sha224, 64),
    "sha256": (hashlib.sha256, 64),
    "sha384": (hashlib.sha384, 128),
    "sha512": (hashlib.sha512, 128),
}


def digest(name: str, data: bytes) -> bytes:
    """Empreinte de data par la fonction de hachage nommée."""
    return HASHES[name][0](data).digest()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    """Double SHA-256, comme pour les en-têtes de bloc Bitcoin."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def hmac(name: str, key: bytes, msg: bytes) -> bytes:
    """
    HMAC selon la RFC 2104 :
        HMAC(K, m) = H((K' ⊕ opad) ‖ H((K' ⊕ ipad) ‖ m))
    où K' est la clé ramenée à la taille de bloc de H.
    """
    hfun, block = HASHES[name]
    if len(key) > block:
        key = hfun(key).digest()
    key = key.ljust(block, b"\x00")
    ipad = bytes(k ^ 0x36 for k in key)
    opad = bytes(k ^ 0x5C for k in key)
    return hfun(opad + hfun(ipad + msg).digest()).digest()
