"""
Blocs et preuve de travail.

En-tête (89 octets) :
    version (4) ‖ height (8) ‖ prev_hash (32) ‖ merkle_root (32)
    ‖ timestamp (8) ‖ difficulty_bits (1) ‖ nonce (4)

Empreinte du bloc = SHA-256d(en-tête). Le bloc est valide pour la preuve
de travail si cette empreinte, lue comme un entier de 256 bits, est
strictement inférieure à la cible 2^(256 − difficulty_bits). Trouver un
nonce demande en moyenne 2^difficulty_bits essais ; vérifier ne coûte
qu'un double hachage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..crypto.hashing import sha256d
from .merkle import MerkleTree
from .transaction import Transaction

MAX_NONCE = 2**32 - 1


def target_for(difficulty_bits: int) -> int:
    return 1 << (256 - difficulty_bits)


@dataclass
class BlockHeader:
    version: int
    height: int
    prev_hash: bytes
    merkle_root: bytes
    timestamp: int
    difficulty_bits: int
    nonce: int = 0

    def _prefix(self) -> bytes:
        return (self.version.to_bytes(4, "big") + self.height.to_bytes(8, "big")
                + self.prev_hash + self.merkle_root
                + self.timestamp.to_bytes(8, "big")
                + self.difficulty_bits.to_bytes(1, "big"))

    def serialize(self) -> bytes:
        return self._prefix() + self.nonce.to_bytes(4, "big")

    def hash(self) -> bytes:
        return sha256d(self.serialize())

    def meets_target(self) -> bool:
        return int.from_bytes(self.hash(), "big") < target_for(self.difficulty_bits)

    def mine(self) -> int:
        """Cherche un nonce valide ; renvoie le nombre d'essais."""
        prefix, target = self._prefix(), target_for(self.difficulty_bits)
        for nonce in range(MAX_NONCE + 1):
            if int.from_bytes(sha256d(prefix + nonce.to_bytes(4, "big")), "big") < target:
                self.nonce = nonce
                return nonce + 1
        raise RuntimeError("espace des nonces épuisé ; changer l'horodatage")


@dataclass
class Block:
    header: BlockHeader
    transactions: list[Transaction] = field(default_factory=list)

    @property
    def hash(self) -> bytes:
        return self.header.hash()

    @property
    def height(self) -> int:
        return self.header.height

    @staticmethod
    def merkle_root_of(transactions: list[Transaction]) -> bytes:
        """Les feuilles sont les transactions sérialisées, signatures comprises."""
        return MerkleTree([tx.serialize() for tx in transactions]).root

    def compute_merkle_root(self) -> bytes:
        return self.merkle_root_of(self.transactions)

    def size(self) -> int:
        return len(self.header.serialize()) + sum(tx.size() for tx in self.transactions)

    def to_dict(self) -> dict:
        h = self.header
        return {
            "hash": self.hash.hex(), "height": h.height, "version": h.version,
            "prev_hash": h.prev_hash.hex(), "merkle_root": h.merkle_root.hex(),
            "timestamp": h.timestamp, "difficulty_bits": h.difficulty_bits,
            "nonce": h.nonce,
            "transactions": [tx.to_dict() for tx in self.transactions],
        }
