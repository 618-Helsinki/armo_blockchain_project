"""
Interface commune des schémas de signature.

La blockchain ne connaît que cette interface : un objet SignatureScheme
sait générer une paire de clés, signer et vérifier des octets. Deux
familles d'implémentations la réalisent :

- les implémentations FROM SCRATCH de ce projet (ScratchECDSA,
  ScratchEd25519), utilisées par défaut ;
- des implémentations de RÉFÉRENCE adossées à des bibliothèques
  reconnues, pour la validation croisée et les mesures comparatives :
      libsecp256k1 (coincurve)  — la bibliothèque de Bitcoin Core
      OpenSSL (cryptography)
      libsodium (PyNaCl)
      python-ecdsa              — Python pur, comparable à notre code

Les objets « clé de signature » des bibliothèques sont mis en cache
(lru_cache), comme un portefeuille garde sa clé chargée : la mesure de
signature porte alors sur la signature seule, pour toutes les
implémentations. La vérification inclut toujours le décodage de la clé
publique, comme lors de la validation d'un bloc.

Formats d'échange, identiques pour toutes les implémentations d'un schéma :
    ECDSA   : clé privée 32 o, clé publique SEC1 compressée 33 o,
              signature brute r ‖ s de 64 o, s normalisé (low-s)
    Ed25519 : clé secrète 32 o, clé publique 32 o, signature 64 o
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from functools import lru_cache

from . import ecdsa as _ecdsa
from . import eddsa as _eddsa
from .curves import SECP256K1

ECDSA_SECP256K1 = "ecdsa-secp256k1"
ED25519 = "ed25519"
SCHEMES = (ECDSA_SECP256K1, ED25519)


class SignatureScheme(ABC):
    scheme: str = ""
    implementation: str = ""
    secret_key_size = 32
    public_key_size = 0
    signature_size = 64

    @abstractmethod
    def generate_keypair(self) -> tuple[bytes, bytes]: ...

    @abstractmethod
    def public_key(self, sk: bytes) -> bytes: ...

    @abstractmethod
    def sign(self, sk: bytes, msg: bytes) -> bytes: ...

    @abstractmethod
    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool: ...

    def __repr__(self) -> str:
        return f"<{self.scheme} / {self.implementation}>"


# ---------------------------------------------------------------------------
# Implémentations from scratch
# ---------------------------------------------------------------------------

class ScratchECDSA(SignatureScheme):
    """ECDSA/secp256k1/SHA-256, nonce RFC 6979, signature low-s."""

    scheme = ECDSA_SECP256K1
    implementation = "from scratch (Python)"
    public_key_size = 33

    def __init__(self, require_low_s: bool = True, nonce: str = "rfc6979"):
        self.require_low_s = require_low_s
        self.nonce = nonce

    def generate_keypair(self):
        d = _ecdsa.generate_private_key(SECP256K1)
        sk = d.to_bytes(32, "big")
        return sk, self.public_key(sk)

    def public_key(self, sk):
        d = int.from_bytes(sk, "big")
        return SECP256K1.encode_point(_ecdsa.public_key(SECP256K1, d))

    def sign(self, sk, msg, *, k: int | None = None):
        d = int.from_bytes(sk, "big")
        r, s = _ecdsa.sign(SECP256K1, d, msg, nonce=self.nonce, k=k)
        return _ecdsa.encode_raw(SECP256K1, r, s)

    def verify(self, pk, msg, sig):
        try:
            Q = SECP256K1.decode_point(pk)
            r, s = _ecdsa.decode_raw(SECP256K1, sig)
        except ValueError:
            return False
        return _ecdsa.verify(SECP256K1, Q, msg, (r, s),
                             require_low_s=self.require_low_s)


class ScratchEd25519(SignatureScheme):
    """Ed25519 selon la RFC 8032."""

    scheme = ED25519
    implementation = "from scratch (Python)"
    public_key_size = 32

    def __init__(self, cofactored: bool = True, reject_small_order: bool = True):
        self.cofactored = cofactored
        self.reject_small_order = reject_small_order

    def generate_keypair(self):
        sk = _eddsa.generate_secret()
        return sk, _eddsa.public_key(sk)

    def public_key(self, sk):
        return _eddsa.public_key(sk)

    def sign(self, sk, msg):
        return _eddsa.sign(sk, msg)

    def verify(self, pk, msg, sig):
        return _eddsa.verify(pk, msg, sig, cofactored=self.cofactored,
                             reject_small_order=self.reject_small_order)


# ---------------------------------------------------------------------------
# Implémentations de référence
# ---------------------------------------------------------------------------

class CoincurveECDSA(SignatureScheme):
    """libsecp256k1 (Bitcoin Core) via coincurve : RFC 6979 + low-s."""

    scheme = ECDSA_SECP256K1
    implementation = "libsecp256k1 (coincurve)"
    public_key_size = 33

    def __init__(self):
        import coincurve
        self._cc = coincurve
        self._key = lru_cache(maxsize=1024)(coincurve.PrivateKey)

    def generate_keypair(self):
        k = self._cc.PrivateKey()
        return k.secret, k.public_key.format(compressed=True)

    def public_key(self, sk):
        return self._cc.PrivateKey(sk).public_key.format(compressed=True)

    def sign(self, sk, msg):
        der = self._key(sk).sign(msg)                      # SHA-256 implicite
        return _ecdsa.encode_raw(SECP256K1, *_ecdsa.decode_der(der))

    def verify(self, pk, msg, sig):
        try:
            r, s = _ecdsa.decode_raw(SECP256K1, sig)
            return self._cc.PublicKey(pk).verify(_ecdsa.encode_der(r, s), msg)
        except Exception:
            return False


class OpenSSLECDSA(SignatureScheme):
    """OpenSSL via cryptography (nonce aléatoire, s normalisé ensuite)."""

    scheme = ECDSA_SECP256K1
    implementation = "OpenSSL (cryptography)"
    public_key_size = 33

    def __init__(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self._ec, self._hashes, self._ser = ec, hashes, serialization
        self._priv = lru_cache(maxsize=1024)(self._derive)

    def _derive(self, sk):
        return self._ec.derive_private_key(int.from_bytes(sk, "big"),
                                           self._ec.SECP256K1())

    def generate_keypair(self):
        k = self._ec.generate_private_key(self._ec.SECP256K1())
        sk = k.private_numbers().private_value.to_bytes(32, "big")
        return sk, self.public_key(sk)

    def public_key(self, sk):
        return self._priv(sk).public_key().public_bytes(
            self._ser.Encoding.X962, self._ser.PublicFormat.CompressedPoint)

    def sign(self, sk, msg):
        der = self._priv(sk).sign(msg, self._ec.ECDSA(self._hashes.SHA256()))
        r, s = _ecdsa.normalize_s(SECP256K1, *_ecdsa.decode_der(der))
        return _ecdsa.encode_raw(SECP256K1, r, s)

    def verify(self, pk, msg, sig):
        try:
            r, s = _ecdsa.decode_raw(SECP256K1, sig)
            key = self._ec.EllipticCurvePublicKey.from_encoded_point(
                self._ec.SECP256K1(), pk)
            key.verify(_ecdsa.encode_der(r, s), msg,
                       self._ec.ECDSA(self._hashes.SHA256()))
            return True
        except Exception:
            return False


class PythonEcdsaECDSA(SignatureScheme):
    """python-ecdsa (Python pur) : point de comparaison direct avec notre code."""

    scheme = ECDSA_SECP256K1
    implementation = "python-ecdsa (Python pur)"
    public_key_size = 33

    def __init__(self):
        import ecdsa as lib
        from ecdsa.util import sigdecode_string, sigencode_string_canonize
        self._lib = lib
        self._enc, self._dec = sigencode_string_canonize, sigdecode_string
        self._key = lru_cache(maxsize=1024)(
            lambda sk: lib.SigningKey.from_string(sk, curve=lib.SECP256k1))

    def generate_keypair(self):
        k = self._lib.SigningKey.generate(curve=self._lib.SECP256k1)
        return bytes(k.to_string()), bytes(k.get_verifying_key().to_string("compressed"))

    def public_key(self, sk):
        k = self._lib.SigningKey.from_string(sk, curve=self._lib.SECP256k1)
        return bytes(k.get_verifying_key().to_string("compressed"))

    def sign(self, sk, msg):
        k = self._key(sk)
        return bytes(k.sign_deterministic(msg, hashfunc=hashlib.sha256,
                                          sigencode=self._enc))

    def verify(self, pk, msg, sig):
        try:
            vk = self._lib.VerifyingKey.from_string(pk, curve=self._lib.SECP256k1)
            return vk.verify(sig, msg, hashfunc=hashlib.sha256,
                             sigdecode=self._dec)
        except Exception:
            return False


class NaClEd25519(SignatureScheme):
    """libsodium via PyNaCl."""

    scheme = ED25519
    implementation = "libsodium (PyNaCl)"
    public_key_size = 32

    def __init__(self):
        import nacl.exceptions
        import nacl.signing
        self._s, self._exc = nacl.signing, nacl.exceptions
        self._key = lru_cache(maxsize=1024)(nacl.signing.SigningKey)

    def generate_keypair(self):
        k = self._s.SigningKey.generate()
        return bytes(k), bytes(k.verify_key)

    def public_key(self, sk):
        return bytes(self._s.SigningKey(sk).verify_key)

    def sign(self, sk, msg):
        return self._key(sk).sign(msg).signature

    def verify(self, pk, msg, sig):
        try:
            self._s.VerifyKey(pk).verify(msg, sig)
            return True
        except Exception:
            return False


class OpenSSLEd25519(SignatureScheme):
    """OpenSSL via cryptography."""

    scheme = ED25519
    implementation = "OpenSSL (cryptography)"
    public_key_size = 32

    def __init__(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        self._ed, self._ser = ed25519, serialization
        self._key = lru_cache(maxsize=1024)(ed25519.Ed25519PrivateKey.from_private_bytes)

    def generate_keypair(self):
        k = self._ed.Ed25519PrivateKey.generate()
        sk = k.private_bytes(self._ser.Encoding.Raw, self._ser.PrivateFormat.Raw,
                             self._ser.NoEncryption())
        return sk, self.public_key(sk)

    def public_key(self, sk):
        return self._ed.Ed25519PrivateKey.from_private_bytes(sk).public_key() \
            .public_bytes(self._ser.Encoding.Raw, self._ser.PublicFormat.Raw)

    def sign(self, sk, msg):
        return self._key(sk).sign(msg)

    def verify(self, pk, msg, sig):
        try:
            self._ed.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except Exception:
            return False


class PythonEcdsaEd25519(SignatureScheme):
    """Ed25519 de python-ecdsa (Python pur)."""

    scheme = ED25519
    implementation = "python-ecdsa (Python pur)"
    public_key_size = 32

    def __init__(self):
        import ecdsa as lib
        self._lib = lib
        self._key = lru_cache(maxsize=1024)(
            lambda sk: lib.SigningKey.from_string(sk, curve=lib.Ed25519))

    def generate_keypair(self):
        k = self._lib.SigningKey.generate(curve=self._lib.Ed25519)
        return bytes(k.to_string()), bytes(k.get_verifying_key().to_string())

    def public_key(self, sk):
        return bytes(self._lib.SigningKey.from_string(sk, curve=self._lib.Ed25519)
                     .get_verifying_key().to_string())

    def sign(self, sk, msg):
        # python-ecdsa renvoie un bytearray : on normalise en bytes
        return bytes(self._key(sk).sign(msg))

    def verify(self, pk, msg, sig):
        try:
            vk = self._lib.VerifyingKey.from_string(pk, curve=self._lib.Ed25519)
            return vk.verify(sig, msg)
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Registres
# ---------------------------------------------------------------------------

def scratch_registry(**options) -> dict[str, SignatureScheme]:
    """Schémas from scratch ; les options règlent les politiques de vérification."""
    return {
        ECDSA_SECP256K1: ScratchECDSA(require_low_s=options.get("require_low_s", True)),
        ED25519: ScratchEd25519(
            cofactored=options.get("cofactored", True),
            reject_small_order=options.get("reject_small_order", True)),
    }


def reference_registry() -> dict[str, SignatureScheme]:
    """Bibliothèques natives les plus rapides de chaque schéma."""
    return {ECDSA_SECP256K1: CoincurveECDSA(), ED25519: NaClEd25519()}


def all_implementations() -> list[SignatureScheme]:
    """Toutes les implémentations disponibles (celles dont la bibliothèque manque sont ignorées)."""
    out: list[SignatureScheme] = [ScratchECDSA(), ScratchEd25519()]
    for cls in (CoincurveECDSA, OpenSSLECDSA, PythonEcdsaECDSA,
                NaClEd25519, OpenSSLEd25519, PythonEcdsaEd25519):
        try:
            out.append(cls())
        except ImportError:
            pass
    return out
