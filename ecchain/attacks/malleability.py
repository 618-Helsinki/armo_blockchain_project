"""
Malléabilité des signatures.

ECDSA : si (r, s) est valide, (r, n − s) l'est aussi (proposition 2 du
rapport). N'importe quel relais peut donc modifier la signature d'une
transaction sans connaître la clé.
Ed25519 : si la vérification ne contrôlait pas S < L, (R, S + L) serait
valide, car [S + L]B = [S]B. La RFC 8032 impose ce contrôle.

Conséquence dans une blockchain où l'identifiant d'une transaction
dépend de sa signature (Bitcoin avant SegWit) : la même transaction
circule sous deux identifiants. Un portefeuille qui suit ses paiements
par identifiant les croit perdus et peut payer deux fois. C'est
l'argument avancé par MtGox en 2014.

Contre-mesures du projet : règle low-s, contrôle S < L, et identifiant
txid calculé sans la signature.
"""

from __future__ import annotations

from dataclasses import replace

from ..blockchain import Blockchain, ChainConfig, ValidationError, Wallet
from ..crypto import ecdsa, eddsa
from ..crypto.curves import SECP256K1
from ..crypto.schemes import ECDSA_SECP256K1, ED25519, ScratchECDSA


def malleate_ecdsa(sig: bytes) -> bytes:
    r, s = ecdsa.decode_raw(SECP256K1, sig)
    return ecdsa.encode_raw(SECP256K1, r, SECP256K1.n - s)


def malleate_ed25519(sig: bytes) -> bytes:
    S = int.from_bytes(sig[32:], "little") + eddsa.L
    return sig[:32] + S.to_bytes(32, "little")


def crypto_level() -> dict:
    """Validité des signatures modifiées selon la politique de vérification."""
    w = Wallet(ECDSA_SECP256K1)
    msg = b"paiement de 10 unites"
    sig = w.impl.sign(w.secret_key, msg)
    sig2 = malleate_ecdsa(sig)
    lax, strict = ScratchECDSA(require_low_s=False), ScratchECDSA(require_low_s=True)

    sk = eddsa.generate_secret()
    pk = eddsa.public_key(sk)
    esig = eddsa.sign(sk, msg)
    esig2 = malleate_ed25519(esig)
    return {
        "ecdsa_original_valid": strict.verify(w.public_key, msg, sig),
        "ecdsa_malleated_differs": sig2 != sig,
        "ecdsa_malleated_valid_without_low_s": lax.verify(w.public_key, msg, sig2),
        "ecdsa_malleated_valid_with_low_s": strict.verify(w.public_key, msg, sig2),
        "ed25519_malleated_valid_without_S_check": eddsa.verify(pk, msg, esig2, check_s_range=False),
        "ed25519_malleated_valid_with_S_check": eddsa.verify(pk, msg, esig2),
    }


def chain_scenario(protected: bool, difficulty_bits: int = 8) -> dict:
    """
    Un relais malveillant intercepte une transaction ECDSA, publie sa
    variante (r, n − s), puis rediffuse l'originale.

    Chaîne naïve (protected=False) : txid dépend de la signature, low-s non
    imposé, pas de nonce de compte. Les deux variantes ont des identifiants
    différents et sont toutes deux acceptées : la victime est débitée deux fois.
    Chaîne protégée : la variante est refusée (s > n/2), et même sans
    low-s l'identifiant et le nonce de compte bloqueraient le doublon.
    """
    cfg = ChainConfig(difficulty_bits=difficulty_bits)
    if not protected:
        cfg = replace(cfg, enforce_low_s=False, txid_includes_signature=True,
                      account_nonces=False)
    alice, bob = Wallet(ECDSA_SECP256K1), Wallet(ED25519)
    miner = Wallet(ED25519)
    chain = Blockchain(cfg, {alice.address: 100})

    tx = alice.transfer(bob.address, 40, 0)
    twin = replace(tx, signature=malleate_ecdsa(tx.signature))
    result = {"txid_original": tx.txid() if protected else tx.wtxid(),
              "txid_twin": twin.txid() if protected else twin.wtxid()}
    accepted = []
    for label, t in (("variante malléable", twin), ("originale", tx)):
        try:
            chain.submit(t)
            accepted.append(label)
        except ValidationError as e:
            result[f"rejet {label}"] = str(e)
    chain.mine_block(miner.address)
    result.update({"accepted": accepted,
                   "alice_balance": chain.balance(alice.address),
                   "bob_balance": chain.balance(bob.address)})
    return result

