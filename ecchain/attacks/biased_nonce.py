"""
Attaque par biais du nonce ECDSA : problème du nombre caché (HNP) et LLL.

Hypothèse : les ℓ bits de poids fort de chaque nonce sont nuls, soit
0 ≤ k_i < B = 2^(256 − ℓ). Ce biais apparaît avec un générateur
défectueux, une troncature, ou une fuite temporelle qui permet de trier
les signatures dont le nonce est court (attaques Minerva et TPM-Fail).

Chaque signature donne une relation linéaire modulo n :
    s_i·k_i ≡ z_i + r_i·d   ⇒   k_i ≡ t_i·d + u_i (mod n)
    avec t_i = r_i·s_i⁻¹ et u_i = z_i·s_i⁻¹.

On construit le réseau engendré par les lignes (dimension m + 2) :
    n·e_i                         pour i = 1..m
    (t_1, …, t_m, B/n, 0)
    (u_1, …, u_m, 0,   B)
Il contient le vecteur court (k_1, …, k_m, d·B/n, B), dont la norme est
d'environ B·√(m + 2). Dès que m·ℓ dépasse un peu 256, ce vecteur est
nettement plus court que ce que prédit l'heuristique gaussienne, et LLL le
fait apparaître dans la base réduite. On multiplie tout par n pour
travailler en entiers.
"""

from __future__ import annotations

import time

from ..crypto import ecdsa
from ..crypto.curves import SECP256K1
from ..crypto.hashing import digest
from ..crypto.modular import inv_mod, random_scalar
from .lattice import lll_reduce


def biased_signatures(curve, d: int, count: int, zero_msb: int,
                      seed: bytes = b"") -> list[tuple[int, int, int]]:
    """Signatures (z, r, s) produites par un signataire dont les nonces ont
    leurs `zero_msb` bits de poids fort à zéro (signataire défectueux simulé)."""
    out, bound = [], 1 << (curve.n.bit_length() - zero_msb)
    for i in range(count):
        msg = seed + b"message biaise %d" % i
        h = digest("sha256", msg)
        k = 1 + random_scalar(bound - 1) if bound > 2 else 1
        r, s = ecdsa.sign_digest(curve, d, h, k=k, low_s=False)
        out.append((ecdsa.bits2int(h, curve.n.bit_length()), r, s))
    return out


def recover_key(curve, sigs: list[tuple[int, int, int]], zero_msb: int,
                Q=None) -> int | None:
    """Retrouve d à partir de signatures dont les nonces ont `zero_msb` bits nuls en tête."""
    n = curve.n
    B = 1 << (n.bit_length() - zero_msb)
    m = len(sigs)
    ts, us = [], []
    for z, r, s in sigs:
        si = inv_mod(s, n)
        ts.append(r * si % n)
        us.append(z * si % n)
    # Base multipliée par n (entiers)
    rows = []
    for i in range(m):
        row = [0] * (m + 2)
        row[i] = n * n
        rows.append(row)
    rows.append([n * t for t in ts] + [B, 0])
    rows.append([n * u for u in us] + [0, B * n])
    for v in lll_reduce(rows):
        if abs(v[-1]) != B * n or v[-2] % B:
            continue
        cand = (v[-2] // B) * (1 if v[-1] > 0 else -1) % n
        for dd in (cand, (-cand) % n):
            if Q is None or curve.mul_base(dd) == Q:
                return dd
    return None


def run_experiment(zero_msb: int, m: int, trials: int = 5,
                   curve=SECP256K1) -> dict:
    """Taux de succès et temps moyen de l'attaque pour (ℓ, m) donnés."""
    ok, t_total = 0, 0.0
    for t in range(trials):
        d = random_scalar(curve.n)
        Q = curve.mul_base(d)
        sigs = biased_signatures(curve, d, m, zero_msb, seed=b"%d|" % t)
        t0 = time.perf_counter()
        found = recover_key(curve, sigs, zero_msb, Q)
        t_total += time.perf_counter() - t0
        ok += found == d
    return {"zero_msb": zero_msb, "signatures": m, "trials": trials,
            "success": ok, "seconds_avg": t_total / trials}
