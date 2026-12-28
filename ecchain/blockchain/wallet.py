"""Portefeuille : une paire de clés d'un schéma donné et son adresse."""

from __future__ import annotations

from ..crypto.schemes import SignatureScheme, scratch_registry
from .transaction import Transaction, address_of


class Wallet:
    def __init__(self, scheme: str, impl: SignatureScheme | None = None,
                 secret_key: bytes | None = None, label: str = ""):
        self.scheme = scheme
        self.impl = impl or scratch_registry()[scheme]
        if secret_key is None:
            self.secret_key, self.public_key = self.impl.generate_keypair()
        else:
            self.secret_key = secret_key
            self.public_key = self.impl.public_key(secret_key)
        self.address = address_of(scheme, self.public_key)
        self.label = label or self.address[:8]

    def __repr__(self) -> str:
        return f"<Wallet {self.label} {self.scheme} {self.address[:12]}…>"

    def transfer(self, recipient: str, amount: int, nonce: int, *,
                 chain_id: int = 1, timestamp: int | None = None,
                 **sign_kwargs) -> Transaction:
        """Construit et signe une transaction. sign_kwargs (ex. k=…) ne sert
        qu'aux démonstrations d'attaques sur des portefeuilles défectueux."""
        tx = Transaction(scheme=self.scheme, sender_pubkey=self.public_key,
                         recipient=recipient, amount=amount, nonce=nonce,
                         chain_id=chain_id)
        if timestamp is not None:
            tx.timestamp = timestamp
        return tx.sign_with(self.impl, self.secret_key, **sign_kwargs)
