"""
Robustesse et limites d'EdDSA.

1. Nonce déterministe : aucune réutilisation possible entre messages
   distincts, même si le générateur aléatoire est défaillant.

2. Attaque « double clé publique » (Chalkias, 2022). De nombreuses
   bibliothèques exposaient sign(sk, pk, M) et faisaient confiance à la
   clé publique fournie. Le nonce r = H(prefix ‖ M) ne dépend pas de pk,
   mais k = H(R ‖ pk ‖ M) en dépend. Deux signatures du même M sous
   deux pk différentes donnent :
       S1 − S2 = (k1 − k2)·a   ⇒   a = (S1 − S2)/(k1 − k2) mod L
   Le scalaire secret a suffit pour signer n'importe quel message.

3. Points de petit ordre (cofacteur 8). Pour la clé publique « neutre »
   A = O, l'équation devient [S]B = R : le couple (R = [S]B, S) est une
   « signature » valide de TOUS les messages. Une signature ne lie plus
   le message (non-répudiation perdue). Rejet des points de petit ordre
   = contre-mesure.

4. Divergence cofactorisé / sans cofacteur. Un signataire malveillant
   ajoute à R un point T d'ordre 8. La signature est valide pour
   [8]SB = [8]R + [8]kA mais invalide pour SB = R + kA. Deux nœuds dont
   les vérificateurs diffèrent se séparent sur le même bloc : c'est une
   scission du consensus.
"""

from __future__ import annotations

import os
from dataclasses import replace

from ..blockchain import (Block, BlockHeader, Blockchain, ChainConfig,
                          Transaction, ValidationError, Wallet)
from ..crypto import eddsa
from ..crypto.curves import ED25519 as C
from ..crypto.hashing import sha512
from ..crypto.modular import inv_mod
from ..crypto.schemes import ED25519

L = C.L


def _h(data: bytes) -> int:
    return int.from_bytes(sha512(data), "little") % L


# ---------------------------------------------------------------------------
# 1. Déterminisme du nonce
# ---------------------------------------------------------------------------

def deterministic_nonce_check(samples: int = 200) -> dict:
    sk = eddsa.generate_secret()
    Rs = {eddsa.sign(sk, b"msg %d" % i)[:32] for i in range(samples)}
    same = eddsa.sign(sk, b"identique") == eddsa.sign(sk, b"identique")
    return {"signatures": samples, "distinct_R": len(Rs), "same_message_same_signature": same}


# ---------------------------------------------------------------------------
# 2. API vulnérable « double clé publique »
# ---------------------------------------------------------------------------

def vulnerable_sign(sk: bytes, pk_supplied: bytes, msg: bytes) -> bytes:
    """Reproduit une API défectueuse qui fait confiance à la clé publique fournie."""
    a, prefix = eddsa.expand_secret(sk)
    r = _h(prefix + msg)
    R = C.encode(C.mul_base(r))
    k = _h(R + pk_supplied + msg)
    return R + ((r + k * a) % L).to_bytes(32, "little")


def forge(a: int, pk: bytes, msg: bytes) -> bytes:
    """Signe msg pour pk en ne connaissant que le scalaire a (nonce quelconque)."""
    r = int.from_bytes(os.urandom(64), "little") % L
    R = C.encode(C.mul_base(r))
    k = _h(R + pk + msg)
    return R + ((r + k * a) % L).to_bytes(32, "little")


def double_pubkey_attack() -> dict:
    sk = eddsa.generate_secret()
    pk = eddsa.public_key(sk)
    other_pk = eddsa.public_key(os.urandom(32))       # toute autre clé valide
    msg = b"message anodin"
    s1 = vulnerable_sign(sk, pk, msg)
    s2 = vulnerable_sign(sk, other_pk, msg)
    k1, k2 = _h(s1[:32] + pk + msg), _h(s2[:32] + other_pk + msg)
    S1, S2 = int.from_bytes(s1[32:], "little"), int.from_bytes(s2[32:], "little")
    a = (S1 - S2) * inv_mod(k1 - k2, L) % L
    forged = forge(a, pk, b"je transfere tout a l'attaquant")
    return {"same_R": s1[:32] == s2[:32],
            "scalar_recovered": a == eddsa.expand_secret(sk)[0] % L,
            "forgery_verifies": eddsa.verify(pk, b"je transfere tout a l'attaquant", forged)}


# ---------------------------------------------------------------------------
# 3. Points de petit ordre
# ---------------------------------------------------------------------------

def small_order_points() -> list[tuple[bytes, int]]:
    """Les 8 points du sous-groupe de torsion, avec leur ordre.
    On projette des points aléatoires par multiplication par L."""
    found: dict[bytes, int] = {}
    while len(found) < 8:
        try:
            P = C.decode(os.urandom(32))
        except ValueError:
            continue
        T = C.mul(L, P)                              # composante de torsion
        for _ in range(8):
            enc = C.encode(T)
            if enc not in found:
                order, X = 1, T
                while not C.is_identity(X):
                    X, order = C.add(X, T), order + 1
                found[enc] = order
            T = C.add(T, C.mul(L, P))
    return sorted(found.items(), key=lambda kv: kv[1])


def universal_forgery() -> dict:
    """Clé publique A = neutre : une seule « signature » vaut pour tout message."""
    A = C.encode((0, 1, 1, 0))
    S = 12345
    sig = C.encode(C.mul_base(S)) + S.to_bytes(32, "little")
    m1, m2 = b"Alice doit 10 a Bob", b"Bob doit 1000 a Alice"
    lax = dict(reject_small_order=False)
    return {
        "same_signature_valid_for_two_messages_lax": eddsa.verify(A, m1, sig, **lax)
        and eddsa.verify(A, m2, sig, **lax),
        "rejected_by_strict_verifier": not eddsa.verify(A, m1, sig),
    }


# ---------------------------------------------------------------------------
# 4. Divergence cofactorisé / sans cofacteur
# ---------------------------------------------------------------------------

def order8_point():
    for enc, order in small_order_points():
        if order == 8:
            return C.decode(enc)
    raise RuntimeError("aucun point d'ordre 8 trouvé")


def torsioned_signature(sk: bytes, msg: bytes) -> bytes:
    """Signature fabriquée : R' = [r]B + T avec T d'ordre 8."""
    a, prefix = eddsa.expand_secret(sk)
    A = C.encode(C.mul_base(a))
    r = _h(prefix + msg)
    R = C.encode(C.add(C.mul_base(r), order8_point()))
    k = _h(R + A + msg)
    return R + ((r + k * a) % L).to_bytes(32, "little")


def consensus_split(difficulty_bits: int = 8) -> dict:
    """Deux nœuds reçoivent le même bloc ; seul leur vérificateur Ed25519 diffère."""
    mallory, bob, miner = Wallet(ED25519), Wallet(ED25519), Wallet(ED25519)
    alloc = {mallory.address: 100}
    base = ChainConfig(difficulty_bits=difficulty_bits)
    node_cof = Blockchain(replace(base, ed25519_cofactored=True), alloc)
    node_nocof = Blockchain(replace(base, ed25519_cofactored=False), alloc)

    tx = Transaction(scheme=ED25519, sender_pubkey=mallory.public_key,
                     recipient=bob.address, amount=50, nonce=0,
                     timestamp=node_cof.tip.header.timestamp + 1)
    tx.signature = torsioned_signature(mallory.secret_key, tx.signing_payload())

    # Le mineur (nœud cofactorisé) construit le bloc ; on le présente aux deux nœuds.
    node_cof.submit(tx)
    block = node_cof.mine_block(miner.address, timestamp=tx.timestamp)
    verdicts = {"cofactorisé": "accepté"}
    try:
        node_nocof.add_block(block)
        verdicts["sans cofacteur"] = "accepté"
    except ValidationError as e:
        verdicts["sans cofacteur"] = f"rejeté : {e}"
    return {"verdicts": verdicts,
            "heights": {"cofactorisé": node_cof.height, "sans cofacteur": node_nocof.height},
            "split": node_cof.tip.hash != node_nocof.tip.hash}
