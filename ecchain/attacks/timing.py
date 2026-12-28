"""
Canal auxiliaire temporel de la multiplication scalaire.

Le double-and-add effectue une addition pour chaque bit à 1 : son temps
d'exécution croît avec le poids de Hamming du scalaire secret. Un
attaquant qui chronomètre des signatures apprend de l'information sur les
nonces ; combinée à l'attaque par réseau (biased_nonce), elle suffit à
retrouver la clé (attaques Minerva, 2020, et TPM-Fail, 2020, sur des
nonces dont on devine la longueur).

L'échelle de Montgomery effectue la même suite d'opérations pour tout
scalaire de même longueur : son temps ne dépend plus du poids.

Remarque : en Python, les entiers de taille variable empêchent tout
véritable temps constant. Cette expérience illustre la fuite structurelle
(nombre d'opérations), pas une implémentation durcie.
"""

from __future__ import annotations

import gc
import random
import statistics
import time

from ..crypto.curves import SECP256K1
from ..crypto.weierstrass import WeierstrassCurve


def scalar_with_weight(bits: int, weight: int, rng: random.Random) -> int:
    """Scalaire de exactement `bits` bits (bit de poids fort à 1) et de poids `weight`."""
    positions = rng.sample(range(bits - 1), weight - 1)
    return (1 << (bits - 1)) | sum(1 << p for p in positions)


class _CountingCurve(WeierstrassCurve):
    """Courbe instrumentée : compte les additions et doublements jacobiens."""

    def __init__(self, base: WeierstrassCurve):
        super().__init__(base.name, base.p, base.a, base.b, *base.G, base.n, base.h)
        self.adds = self.dbls = 0

    def jac_add(self, J1, J2):
        self.adds += 1
        return super().jac_add(J1, J2)

    def jac_add_affine(self, J1, Q):
        self.adds += 1
        return super().jac_add_affine(J1, Q)

    def jac_double(self, J):
        self.dbls += 1
        return super().jac_double(J)


def operation_counts(k: int, curve=SECP256K1) -> dict:
    """Nombre exact d'additions et de doublements de chaque méthode pour k."""
    out = {}
    for name in ("mul", "mul_ladder"):
        c = _CountingCurve(curve)
        getattr(c, name)(k, c.G)
        out[name] = {"additions": c.adds, "doublements": c.dbls}
    return out


def experiment(weights=range(16, 256, 24), per_weight: int = 15,
               repeats: int = 3, seed: int = 7, curve=SECP256K1) -> list[dict]:
    """
    Pour chaque poids de Hamming, `per_weight` scalaires de 256 bits.
    Les mesures sont entrelacées : à chacun des `repeats` tours, on parcourt
    TOUS les poids et, pour chaque scalaire, on chronomètre les deux
    méthodes l'une après l'autre. Une phase lente de la machine touche donc
    tous les poids et les deux méthodes à la fois, au lieu de fausser un
    seul point. Pour chaque scalaire on garde le minimum sur les tours, puis
    la médiane sur les scalaires d'un même poids. Ramasse-miettes désactivé.
    """
    rng = random.Random(seed)
    P = curve.G
    weights = list(weights)
    scalars = {w: [scalar_with_weight(256, w, rng) for _ in range(per_weight)]
               for w in weights}
    best = {(w, i, m): float("inf") for w in weights for i in range(per_weight)
            for m in ("da", "ld")}
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(repeats):
            for w in weights:
                for i, k in enumerate(scalars[w]):
                    for m, fn in (("da", curve.mul), ("ld", curve.mul_ladder)):
                        t0 = time.perf_counter()
                        fn(k, P)
                        dt = time.perf_counter() - t0
                        if dt < best[(w, i, m)]:
                            best[(w, i, m)] = dt
    finally:
        if gc_was_enabled:
            gc.enable()
    rows = []
    for w in weights:
        rows.append({"weight": w,
                     "double_and_add_ms": 1000 * statistics.median(
                         best[(w, i, "da")] for i in range(per_weight)),
                     "ladder_ms": 1000 * statistics.median(
                         best[(w, i, "ld")] for i in range(per_weight))})
    return rows


def slope(rows: list[dict], key: str) -> float:
    """Pente de la droite des moindres carrés (ms par bit à 1)."""
    xs = [r["weight"] for r in rows]
    return statistics.linear_regression(xs, [r[key] for r in rows]).slope


def correlation(rows: list[dict], key: str) -> float:
    xs = [r["weight"] for r in rows]
    ys = [r[key] for r in rows]
    return statistics.correlation(xs, ys)
