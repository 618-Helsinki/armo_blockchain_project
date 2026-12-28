"""
Transactions signées, multi-schéma.

Champs :
    scheme         "ecdsa-secp256k1", "ed25519" ou "coinbase"
    sender_pubkey  clé publique de l'expéditeur (33 o ou 32 o) ;
                   l'adresse de l'expéditeur en est dérivée
    recipient      adresse du destinataire (20 octets, en hexadécimal)
    amount         montant (entier, unités indivisibles)
    nonce          nonce de COMPTE : numéro d'ordre de la transaction pour
                   cet expéditeur (0, 1, 2…) ; protège contre le rejeu
    timestamp      horodatage Unix (secondes)
    chain_id       identifiant du réseau ; protège contre le rejeu
                   d'une chaîne à l'autre (même idée que l'EIP-155)
    signature      64 octets

Le message signé est une sérialisation CANONIQUE de tous les champs sauf
la signature : chaque champ est préfixé par sa longueur, dans un ordre
fixe, derrière une étiquette de domaine. Deux transactions différentes ne
peuvent donc pas produire les mêmes octets signés, et une signature
produite pour un autre usage ne peut pas être réinterprétée comme une
transaction.

Deux identifiants :
    txid  = SHA-256d(message signé)            indépendant de la signature
    wtxid = SHA-256d(message signé ‖ signature) engagé dans l'arbre de Merkle
txid ne change pas si un tiers modifie la signature (malléabilité) ; le
bloc s'engage malgré tout sur les signatures via wtxid, comme le fait
SegWit dans Bitcoin.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from ..crypto.hashing import sha256, sha256d

TX_DOMAIN = b"ECCHAIN/TX/v1"
COINBASE = "coinbase"


def address_of(scheme: str, pubkey: bytes) -> str:
    """Adresse = 20 premiers octets de SHA-256(schéma ‖ clé publique), en hexadécimal."""
    return sha256(scheme.encode() + b"|" + pubkey)[:20].hex()


@dataclass
class Transaction:
    scheme: str
    sender_pubkey: bytes
    recipient: str
    amount: int
    nonce: int
    timestamp: int = field(default_factory=lambda: int(time.time()))
    chain_id: int = 1
    signature: bytes = b""

    # ------------------------------------------------------------------
    # Sérialisation canonique et identifiants
    # ------------------------------------------------------------------

    def signing_payload(self) -> bytes:
        fields = (
            TX_DOMAIN,
            self.scheme.encode(),
            self.sender_pubkey,
            bytes.fromhex(self.recipient),
            self.amount.to_bytes(8, "big"),
            self.nonce.to_bytes(8, "big"),
            self.timestamp.to_bytes(8, "big"),
            self.chain_id.to_bytes(4, "big"),
        )
        return b"".join(len(f).to_bytes(2, "big") + f for f in fields)

    def serialize(self) -> bytes:
        """Octets transmis sur le réseau : message signé ‖ signature."""
        return self.signing_payload() + len(self.signature).to_bytes(2, "big") + self.signature

    def txid(self) -> str:
        return sha256d(self.signing_payload())[::-1].hex()

    def wtxid(self) -> str:
        return sha256d(self.serialize())[::-1].hex()

    @property
    def sender(self) -> str:
        return address_of(self.scheme, self.sender_pubkey)

    @property
    def is_coinbase(self) -> bool:
        return self.scheme == COINBASE

    def size(self) -> int:
        return len(self.serialize())

    # ------------------------------------------------------------------
    # Signature
    # ------------------------------------------------------------------

    def sign_with(self, scheme_impl, secret_key: bytes, **kwargs) -> "Transaction":
        if scheme_impl.scheme != self.scheme:
            raise ValueError("le schéma de la clé ne correspond pas à la transaction")
        self.signature = scheme_impl.sign(secret_key, self.signing_payload(), **kwargs)
        return self

    def verify_with(self, scheme_impl) -> bool:
        return scheme_impl.verify(self.sender_pubkey, self.signing_payload(),
                                  self.signature)

    # ------------------------------------------------------------------
    # Représentation JSON
    # ------------------------------------------------------------------

    def to_dict(self) -> dict:
        d = asdict(self)
        d["sender_pubkey"] = self.sender_pubkey.hex()
        d["signature"] = self.signature.hex()
        d["txid"] = self.txid()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        return cls(scheme=d["scheme"],
                   sender_pubkey=bytes.fromhex(d["sender_pubkey"]),
                   recipient=d["recipient"], amount=d["amount"],
                   nonce=d["nonce"], timestamp=d["timestamp"],
                   chain_id=d["chain_id"],
                   signature=bytes.fromhex(d["signature"]))

    @classmethod
    def coinbase(cls, miner: str, reward: int, height: int,
                 chain_id: int, timestamp: int) -> "Transaction":
        """Transaction de récompense : crée la monnaie, sans signature.
        Le nonce vaut la hauteur du bloc, ce qui rend chaque coinbase unique."""
        return cls(scheme=COINBASE, sender_pubkey=b"", recipient=miner,
                   amount=reward, nonce=height, timestamp=timestamp,
                   chain_id=chain_id)
