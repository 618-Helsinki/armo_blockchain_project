"""
Réutilisation du nonce ECDSA : récupération de la clé privée.

Deux signatures (r, s1) et (r, s2) de deux messages z1 ≠ z2 avec le même
nonce k partagent r = x(k·G). On a :
    s1·k ≡ z1 + r·d   et   s2·k ≡ z2 + r·d   (mod n)
Par soustraction, (s1 − s2)·k ≡ z1 − z2, d'où
    k = (z1 − z2) / (s1 − s2)   puis   d = (s1·k − z1) / r   (mod n).

Avec la normalisation low-s, chaque s peut avoir été remplacé par −s : on
essaie les quatre combinaisons de signes et l'on garde la clé qui
reproduit la clé publique.

C'est l'erreur qui a compromis la clé de signature de la PlayStation 3
(2010) et des portefeuilles Bitcoin sous Android (2013).
"""

from __future__ import annotations

from collections import defaultdict

from ..blockchain import Blockchain, ChainConfig, Transaction, Wallet
from ..crypto import ecdsa
from ..crypto.curves import SECP256K1
from ..crypto.hashing import sha256
from ..crypto.modular import inv_mod
from ..crypto.schemes import ECDSA_SECP256K1


def recover_private_key(z1: int, sig1: tuple[int, int], z2: int,
                        sig2: tuple[int, int], Q, curve=SECP256K1) -> int | None:
    (r1, s1), (r2, s2) = sig1, sig2
    if r1 != r2:
        return None
    n, r = curve.n, r1
    for a in (s1, n - s1):
        for b in (s2, n - s2):
            if (a - b) % n == 0:
                continue
            k = (z1 - z2) * inv_mod(a - b, n) % n
            d = (a * k - z1) * inv_mod(r, n) % n
            if curve.mul_base(d) == Q:
                return d
    return None


def _z(tx: Transaction) -> int:
    return ecdsa.bits2int(sha256(tx.signing_payload()), 256)


def scan_chain(chain: Blockchain) -> list[tuple[Transaction, Transaction]]:
    """Cherche dans toute la chaîne deux signatures ECDSA d'un même
    expéditeur avec la même valeur de r."""
    seen: dict[tuple[bytes, int], Transaction] = {}
    pairs = []
    for block in chain.blocks:
        for tx in block.transactions:
            if tx.scheme != ECDSA_SECP256K1:
                continue
            r, _ = ecdsa.decode_raw(SECP256K1, tx.signature)
            key = (tx.sender_pubkey, r)
            if key in seen:
                pairs.append((seen[key], tx))
            else:
                seen[key] = tx
    return pairs


def chain_scenario(difficulty_bits: int = 10) -> dict:
    """
    Scénario complet sur la blockchain :
      1. le portefeuille défectueux de la victime signe deux paiements avec
         le même nonce k (générateur aléatoire bloqué) ;
      2. l'attaquant parcourt la chaîne publique et repère le r répété ;
      3. il calcule la clé privée et signe un virement du solde restant
         vers lui-même ; la chaîne l'accepte, car la signature est valide.
    """
    victim = Wallet(ECDSA_SECP256K1, label="Victime")
    shop = Wallet(ECDSA_SECP256K1, label="Marchand")
    attacker = Wallet(ECDSA_SECP256K1, label="Attaquant")
    miner = Wallet(ECDSA_SECP256K1, label="Mineur")
    chain = Blockchain(ChainConfig(difficulty_bits=difficulty_bits),
                       {victim.address: 1000})

    stuck_k = 0xC0FFEE  # le « hasard » du portefeuille défectueux
    for amount in (10, 25):
        chain.submit(victim.transfer(shop.address, amount,
                                     chain.next_nonce(victim.address), k=stuck_k))
    chain.mine_block(miner.address)

    pairs = scan_chain(chain)
    tx1, tx2 = pairs[0]
    Q = SECP256K1.decode_point(tx1.sender_pubkey)
    d = recover_private_key(_z(tx1), ecdsa.decode_raw(SECP256K1, tx1.signature),
                            _z(tx2), ecdsa.decode_raw(SECP256K1, tx2.signature), Q)

    stolen = Wallet(ECDSA_SECP256K1, secret_key=d.to_bytes(32, "big"))
    loot = chain.balance(victim.address)
    chain.submit(stolen.transfer(attacker.address, loot, chain.next_nonce(victim.address)))
    chain.mine_block(miner.address)

    return {
        "reused_r_pairs": len(pairs),
        "key_recovered": stolen.address == victim.address,
        "stolen_amount": loot,
        "victim_balance": chain.balance(victim.address),
        "attacker_balance": chain.balance(attacker.address),
        "chain_valid": chain.validate_chain().valid,
    }


def rfc6979_prevents_reuse(samples: int = 200) -> dict:
    """Contrôle : avec la RFC 6979, aucun r ne se répète entre messages distincts."""
    w = Wallet(ECDSA_SECP256K1)
    rs = defaultdict(int)
    for i in range(samples):
        tx = w.transfer("00" * 20, 1 + i, i)
        rs[ecdsa.decode_raw(SECP256K1, tx.signature)[0]] += 1
    return {"signatures": samples, "distinct_r": len(rs)}
