"""
Rejeu de transaction.

Une transaction signée est un objet public : n'importe qui peut la
rediffuser. Sans mécanisme d'unicité, le réseau la ré-exécute et débite
l'expéditeur une seconde fois.

Contre-mesures comparées :
  1. aucune                 → le rejeu réussit ;
  2. mémoire des txid       → bloque le rejeu à l'identique, mais l'état
                              croît sans fin, et si le txid dépend de la
                              signature, une variante malléable passe ;
  3. nonce de compte        → la signature couvre le numéro d'ordre :
                              une transaction n'est valable qu'une fois et
                              dans l'ordre (modèle d'Ethereum) ;
  4. chain_id               → une transaction d'un réseau de test ne peut
                              pas être rejouée sur le réseau principal.
"""

from __future__ import annotations

from dataclasses import replace

from ..blockchain import Blockchain, ChainConfig, ValidationError, Wallet
from ..crypto.schemes import ECDSA_SECP256K1, ED25519
from .malleability import malleate_ecdsa

POLICIES = {
    "aucune protection": dict(account_nonces=False, dedupe_txids=False,
                              enforce_low_s=False, txid_includes_signature=True),
    "mémoire des txid (txid malléable, sans low-s)": dict(
        account_nonces=False, dedupe_txids=True, enforce_low_s=False,
        txid_includes_signature=True),
    "nonce de compte, sans low-s": dict(enforce_low_s=False,
                                        txid_includes_signature=True),
    "nonce de compte + low-s (configuration du projet)": dict(),
}


def _attempt(chain: Blockchain, tx, miner) -> str:
    try:
        chain.submit(tx)
        chain.mine_block(miner.address)
        return "acceptée"
    except ValidationError as e:
        return f"refusée : {e}"


def scenario(policy: str, difficulty_bits: int = 8) -> dict:
    cfg = replace(ChainConfig(difficulty_bits=difficulty_bits), **POLICIES[policy])
    alice, bob, miner = Wallet(ECDSA_SECP256K1), Wallet(ED25519), Wallet(ED25519)
    chain = Blockchain(cfg, {alice.address: 100})
    tx = alice.transfer(bob.address, 30, 0)
    first = _attempt(chain, tx, miner)
    exact = _attempt(chain, tx, miner)                       # rejeu à l'identique
    malleated = _attempt(chain, replace(tx, signature=malleate_ecdsa(tx.signature)), miner)
    return {"policy": policy, "first": first, "exact_replay": exact,
            "malleated_replay": malleated,
            "alice_balance": chain.balance(alice.address),
            "bob_balance": chain.balance(bob.address)}


def cross_chain(check_chain_id: bool, difficulty_bits: int = 8) -> dict:
    """Une transaction signée pour le réseau de test (chain_id = 2) est
    rejouée sur le réseau principal (chain_id = 1)."""
    alice, bob, miner = Wallet(ED25519), Wallet(ED25519), Wallet(ED25519)
    alloc = {alice.address: 100}
    mainnet = Blockchain(ChainConfig(chain_id=1, difficulty_bits=difficulty_bits,
                                     check_chain_id=check_chain_id), alloc)
    testnet_tx = alice.transfer(bob.address, 60, 0, chain_id=2)
    outcome = _attempt(mainnet, testnet_tx, miner)
    return {"check_chain_id": check_chain_id, "outcome": outcome,
            "alice_mainnet_balance": mainnet.balance(alice.address)}

