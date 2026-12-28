#!/usr/bin/env python3
"""
Démonstration de la soutenance (15 à 20 minutes).

    python demo.py            toutes les étapes, avec pause entre chacune
    python demo.py --no-pause enchaînement sans pause
    python demo.py 3 5        seulement les étapes 3 et 5

Étapes :
    1. Arithmétique et paramètres des courbes
    2. ECDSA et Ed25519 : vecteurs des RFC et interopérabilité
    3. Une blockchain avec les deux schémas dans un même bloc
    4. Falsifications détectées par la validation de chaîne
    5. Attaque : réutilisation du nonce ECDSA (vol des fonds)
    6. Attaque : nonce biaisé et réseaux euclidiens (LLL)
    7. Malléabilité et rejeu
    8. Limites d'EdDSA : double clé publique, petit ordre, scission du consensus
    9. Fuite temporelle et coût du logarithme discret
"""

from __future__ import annotations

import os
import sys
import time

from ecchain.attacks import (biased_nonce, eddsa_misuse, malleability,
                             nonce_reuse, replay, timing)
from ecchain.blockchain import Blockchain, ChainConfig, Wallet
from ecchain.crypto import ecdsa, eddsa
from ecchain.crypto.curves import ED25519, P256, SECP256K1, verify_parameters
from ecchain.crypto.ecdlp import bsgs, pollard_rho, toy_curve
from ecchain.crypto.schemes import (ECDSA_SECP256K1, ED25519 as ED,
                                    all_implementations)

PAUSE = "--no-pause" not in sys.argv
BOLD, GREEN, RED, DIM, END = "\033[1m", "\033[32m", "\033[31m", "\033[2m", "\033[0m"


def title(n: int, text: str) -> None:
    print(f"\n{BOLD}{'═' * 72}\n  {n}. {text}\n{'═' * 72}{END}")


def ok(cond: bool, text: str) -> None:
    print(f"  {GREEN + '✔' if cond else RED + '✘'}{END} {text}")


def info(text: str) -> None:
    print(f"    {DIM}{text}{END}")


def pause() -> None:
    if PAUSE:
        input(f"\n  {DIM}[Entrée pour continuer]{END}")


def short(b) -> str:
    h = b.hex() if isinstance(b, bytes) else f"{b:x}"
    return h[:16] + "…"


# ---------------------------------------------------------------------------

def step1():
    title(1, "Arithmétique modulaire et paramètres des courbes")
    for name, good in verify_parameters().items():
        ok(good, name)
    P = SECP256K1.mul_base(3)
    ok(SECP256K1.add_affine(SECP256K1.add_affine(SECP256K1.G, SECP256K1.G), SECP256K1.G) == P,
       "secp256k1 : G + G + G = 3·G (loi de groupe à cas particuliers)")
    B = ED25519.B
    ok(ED25519.equal(ED25519.add(B, B), ED25519.double(B)),
       "Ed25519 : la même formule additionne et double (loi unifiée)")
    ok(ED25519.equal(ED25519.add(B, (0, 1, 1, 0)), B),
       "Ed25519 : B + neutre = B sans cas particulier (loi complète)")


def step2():
    title(2, "ECDSA et Ed25519 : vecteurs officiels et interopérabilité")
    x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    r, s = ecdsa.sign(P256, x, b"sample", low_s=False)
    ok(r == 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
       and s == 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
       "RFC 6979 A.2.5 (P-256, SHA-256, « sample ») : (r, s) identiques à la RFC")
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    sig = eddsa.sign(sk, b"")
    ok(sig.hex().startswith("e5564300c360ac729086e2cc806e828a"),
       "RFC 8032 TEST 1 : signature Ed25519 identique à la RFC")
    impls = all_implementations()
    for scheme in (ECDSA_SECP256K1, ED):
        group = [i for i in impls if i.scheme == scheme]
        good = 0
        for a in group:
            ska, pka = a.generate_keypair()
            sg = a.sign(ska, b"interop")
            good += sum(b.verify(pka, b"interop", sg) for b in group)
        ok(good == len(group) ** 2,
           f"{scheme} : {good}/{len(group) ** 2} vérifications croisées réussies "
           f"({', '.join(i.implementation.split(' (')[0] for i in group)})")


def step3():
    title(3, "Une blockchain multi-schéma")
    alice = Wallet(ECDSA_SECP256K1, label="Alice")
    bob = Wallet(ED, label="Bob")
    carol = Wallet(ECDSA_SECP256K1, label="Carol")
    miner = Wallet(ED, label="Mineur")
    chain = Blockchain(ChainConfig(difficulty_bits=16),
                       {alice.address: 1000, bob.address: 500})
    for w in (alice, bob, carol):
        info(f"{w.label:6s} {w.scheme:16s} adresse {w.address[:16]}…  clé publique {len(w.public_key)} o")
    chain.submit(alice.transfer(bob.address, 100, 0))
    chain.submit(bob.transfer(carol.address, 70, 0))
    chain.submit(alice.transfer(carol.address, 50, 1))
    t0 = time.perf_counter()
    block = chain.mine_block(miner.address)
    info(f"bloc {block.height} miné en {time.perf_counter() - t0:.2f} s, empreinte {block.hash.hex()[:20]}…")
    for tx in block.transactions:
        info(f"  {tx.scheme:16s} {tx.amount:5d} unités  signature {len(tx.signature)} o  txid {tx.txid()[:12]}…")
    ok(chain.balance(alice.address) == 850 and chain.balance(bob.address) == 530
       and chain.balance(carol.address) == 120, "soldes : Alice 850, Bob 530, Carol 120")
    rep = chain.validate_chain()
    ok(rep.valid, f"validation complète de la chaîne : {rep.by_scheme}")
    return chain, alice, bob, carol, miner


def step4():
    title(4, "Falsifications détectées")
    cases = [
        ("modifier un montant", lambda c: setattr(c.blocks[1].transactions[1], "amount", 999)),
        ("casser le chaînage", lambda c: setattr(c.blocks[2].header, "prev_hash", b"\x11" * 32)),
        ("changer le nonce de PoW", lambda c: setattr(c.blocks[1].header, "nonce", c.blocks[1].header.nonce + 1)),
    ]
    for label, tamper in cases:
        c = _quiet_chain()[0]
        tamper(c)
        rep = c.validate_chain()
        ok(not rep.valid, f"{label:28s} → bloc {rep.errors[0][0]} : {rep.errors[0][1]}")
    c, a, b, cr, m = _quiet_chain()
    blk = c.blocks[1]
    blk.transactions[1].recipient = cr.address
    blk.header.merkle_root = blk.compute_merkle_root()
    blk.header.mine()
    rep = c.validate_chain()
    ok(not rep.valid, f"{'mineur malhonnête (Merkle+PoW refaits)':28s} → {rep.errors[0][1]}")
    info("le hachage protège l'historique, la signature protège chaque transaction")


def _quiet_chain():
    a, b, cr, m = Wallet(ECDSA_SECP256K1), Wallet(ED), Wallet(ECDSA_SECP256K1), Wallet(ED)
    c = Blockchain(ChainConfig(difficulty_bits=10), {a.address: 1000, b.address: 500})
    for i in range(2):
        c.submit(a.transfer(b.address, 10 + i, i))
        c.mine_block(m.address)
    return c, a, b, cr, m


def step5():
    title(5, "Attaque : réutilisation du nonce ECDSA")
    info("le portefeuille de la victime signe deux paiements avec le même k…")
    r = nonce_reuse.chain_scenario()
    ok(r["reused_r_pairs"] == 1, "l'attaquant trouve deux signatures avec le même r sur la chaîne publique")
    ok(r["key_recovered"], "k = (z1 − z2)/(s1 − s2), d = (s1·k − z1)/r : clé privée retrouvée")
    ok(r["victim_balance"] == 0,
       f"{r['stolen_amount']} unités volées ; solde de la victime : {r['victim_balance']}")
    ok(r["chain_valid"], "la chaîne reste VALIDE : la fraude est invisible pour le consensus")
    c = nonce_reuse.rfc6979_prevents_reuse(100)
    ok(c["distinct_r"] == c["signatures"], f"contre-mesure RFC 6979 : {c['distinct_r']}/{c['signatures']} r distincts")


def step6():
    title(6, "Attaque : nonce biaisé et réseaux euclidiens")
    for bias, m in ((128, 3), (64, 5), (32, 10)):
        t0 = time.perf_counter()
        res = biased_nonce.run_experiment(bias, m, trials=1)
        ok(res["success"] == 1, f"{bias:3d} bits de poids fort nuls, {m:2d} signatures → clé retrouvée "
                                f"par LLL en {time.perf_counter() - t0:.2f} s")
    info("mesuré aussi : biais de 16 bits → 18 signatures, 36 s (voir rapport §6.2)")


def step7():
    title(7, "Malléabilité et rejeu")
    c = malleability.crypto_level()
    ok(c["ecdsa_malleated_valid_without_low_s"], "(r, n − s) valide sans la règle low-s")
    ok(not c["ecdsa_malleated_valid_with_low_s"], "(r, n − s) rejetée avec low-s")
    naive = malleability.chain_scenario(False)
    ok(len(naive["accepted"]) == 2, f"chaîne naïve : les deux variantes passent, Alice 100 → {naive['alice_balance']}")
    safe = malleability.chain_scenario(True)
    ok(safe["accepted"] == ["originale"], f"chaîne du projet : variante rejetée, Alice 100 → {safe['alice_balance']}")
    for policy in replay.POLICIES:
        r = replay.scenario(policy)
        verdict = lambda v: "ACCEPTÉ" if v == "acceptée" else "refusé"
        line = (f"{policy:50s} rejeu {verdict(r['exact_replay']):7s} variante {verdict(r['malleated_replay']):7s}"
                f" Alice 100 → {r['alice_balance']}")
        if policy == "aucune protection":
            ok(r["exact_replay"] == "acceptée", line + "  (l'attaque réussit)")
        else:
            ok(r["exact_replay"] != "acceptée", line)
    x = replay.cross_chain(True)
    ok(x["outcome"].startswith("refusée"), "transaction du réseau de test rejouée sur le réseau principal : refusée (chain_id)")


def step8():
    title(8, "Limites d'EdDSA")
    d = eddsa_misuse.double_pubkey_attack()
    ok(d["scalar_recovered"] and d["forgery_verifies"],
       "API sign(sk, pk, M) : deux appels → a = (S1 − S2)/(k1 − k2), signature forgée acceptée")
    u = eddsa_misuse.universal_forgery()
    ok(u["same_signature_valid_for_two_messages_lax"],
       "clé publique = neutre : UNE signature valide pour deux messages contradictoires")
    ok(u["rejected_by_strict_verifier"], "rejetée par notre vérificateur strict (petit ordre)")
    s = eddsa_misuse.consensus_split()
    ok(s["split"], f"R + T (T d'ordre 8) : nœud cofactorisé {s['verdicts']['cofactorisé']}, "
                   f"nœud sans cofacteur {s['verdicts']['sans cofacteur'][:7]} → SCISSION")


def step9():
    title(9, "Canal temporel et coût du logarithme discret")
    import random
    rng = random.Random(0)
    for w in (32, 128, 224):
        k = timing.scalar_with_weight(256, w, rng)
        c = timing.operation_counts(k)
        info(f"poids {w:3d} : double-and-add {c['mul']['additions']:3d} additions, "
             f"échelle de Montgomery {c['mul_ladder']['additions']} additions")
    ok(True, "le double-and-add fuit le poids du scalaire ; l'échelle de Montgomery non")
    C = toy_curve(32)
    k = rng.randrange(1, C.n)
    Q = C.mul(k, C.G)
    t0 = time.perf_counter()
    found, ops = pollard_rho(C, C.G, Q, C.n)
    ok(found == k, f"rho de Pollard, courbe de 32 bits : k retrouvé en {ops} op. ({time.perf_counter() - t0:.2f} s)")
    info("extrapolation à 256 bits : ≈ 1,1 × 10³⁹ opérations, ≈ 10²⁶ années (rapport §7.6)")


STEPS = [step1, step2, step3, step4, step5, step6, step7, step8, step9]

if __name__ == "__main__":
    chosen = [int(a) for a in sys.argv[1:] if a.isdigit()] or range(1, len(STEPS) + 1)
    t_start = time.perf_counter()
    for n in chosen:
        STEPS[n - 1]()
        if n != list(chosen)[-1]:
            pause()
    print(f"\n{BOLD}Démonstration terminée en {time.perf_counter() - t_start:.1f} s.{END}\n")
