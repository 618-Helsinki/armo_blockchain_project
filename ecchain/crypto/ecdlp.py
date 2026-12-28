"""
Problème du logarithme discret sur courbe elliptique (ECDLP).

Étant donnés P d'ordre premier n et Q = k·P, retrouver k.

Deux algorithmes génériques, en O(√n) opérations de groupe :
  - Baby-Step Giant-Step (Shanks) : temps et mémoire en O(√n) ;
  - rho de Pollard : temps O(√n) attendu, mémoire O(1).

Pour mesurer leur coût, on fabrique des courbes « jouets » de la même
forme que secp256k1 (y² = x³ + b, j-invariant 0) mais de 16 à 40 bits,
d'ordre premier. Leur cardinal se calcule sans comptage de points grâce
à la multiplication complexe : pour p ≡ 1 (mod 3), on écrit
p = u² + 3w² (algorithme de Cornacchia) ; les six tordues de
y² = x³ + b ont alors pour traces de Frobenius
    t ∈ {±2u, ±(u + 3w), ±(u − 3w)}
et pour cardinaux p + 1 − t. Un point aléatoire indique laquelle est la
bonne.
"""

from __future__ import annotations

import random

from .modular import inv_mod, is_probable_prime, sqrt_mod
from .weierstrass import WeierstrassCurve


# ---------------------------------------------------------------------------
# Courbes jouets d'ordre premier, de la forme y² = x³ + b
# ---------------------------------------------------------------------------

def _cornacchia_3(p: int) -> tuple[int, int] | None:
    """Résout u² + 3w² = p (p premier ≡ 1 mod 3) par l'algorithme de Cornacchia."""
    r = sqrt_mod(p - 3, p)              # racine de −3 modulo p
    if r is None:
        return None
    if 2 * r < p:
        r = p - r
    a, b = p, r
    while b * b >= p:
        a, b = b, a % b
    rest = p - b * b
    if rest % 3:
        return None
    w2 = rest // 3
    w = int(w2 ** 0.5)
    while w * w > w2:
        w -= 1
    while (w + 1) * (w + 1) <= w2:
        w += 1
    return (b, w) if w * w == w2 else None


def _random_point(p: int, b: int, rng: random.Random):
    while True:
        x = rng.randrange(p)
        y = sqrt_mod(x * x * x + b, p)
        if y is not None and y != 0:
            return (x, y)


def toy_curve(bits: int, seed: int = 0) -> WeierstrassCurve:
    """Courbe y² = x³ + b sur F_p (p de `bits` bits) dont le groupe est d'ordre premier."""
    rng = random.Random(seed * 1000 + bits)
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if p % 3 != 1 or not is_probable_prime(p):
            continue
        uw = _cornacchia_3(p)
        if uw is None:
            continue
        u, w = uw
        orders = {p + 1 - t for t in (2 * u, -2 * u, u + 3 * w, -(u + 3 * w),
                                       u - 3 * w, -(u - 3 * w))}
        primes = [N for N in orders if is_probable_prime(N)]
        if not primes:
            continue
        for b in range(1, 50):
            curve = WeierstrassCurve(f"jouet-{bits}", p, 0, b, 1, 1, 1)
            P = _random_point(p, b, rng)
            for N in primes:
                if curve.mul(N, P) is None:
                    return WeierstrassCurve(f"y²=x³+{b} sur F_p ({bits} bits)",
                                            p, 0, b, P[0], P[1], N)


# ---------------------------------------------------------------------------
# Arithmétique affine minimale pour les marches aléatoires
# ---------------------------------------------------------------------------

def _add(curve: WeierstrassCurve, P, Q):
    return curve.add_affine(P, Q)


# ---------------------------------------------------------------------------
# Baby-Step Giant-Step
# ---------------------------------------------------------------------------

def bsgs(curve: WeierstrassCurve, P, Q, n: int) -> tuple[int | None, int]:
    """
    Écrit k = i·m + j avec m = ⌈√n⌉ et 0 ≤ i, j < m.
    Pas de bébé : on mémorise j·P pour j < m.
    Pas de géant : on calcule Q − i·(m·P) jusqu'à tomber dans la table.
    Renvoie (k, nombre d'opérations de groupe).
    """
    m = 1
    while m * m < n:
        m += 1
    table, R, ops = {}, None, 0
    for j in range(m):
        table.setdefault(R, j)
        R = _add(curve, R, P)
        ops += 1
    step = curve.neg(curve.mul(m, P))           # −m·P
    G = Q
    for i in range(m):
        j = table.get(G)
        if j is not None:
            return (i * m + j) % n, ops
        G = _add(curve, G, step)
        ops += 1
    return None, ops


# ---------------------------------------------------------------------------
# Rho de Pollard (marche r-additive de Teske, détection de cycle de Floyd)
# ---------------------------------------------------------------------------

def pollard_rho(curve: WeierstrassCurve, P, Q, n: int, r: int = 16,
                seed: int = 1) -> tuple[int | None, int]:
    """
    On maintient X = a·P + b·Q. La marche ajoute à X l'un de r points
    M_i = c_i·P + d_i·Q choisi d'après x(X) mod r : elle se comporte comme
    une fonction aléatoire, et une collision X_i = X_2i apparaît après
    ≈ √(πn/2) pas (paradoxe des anniversaires). Alors
        a1·P + b1·Q = a2·P + b2·Q  ⇒  k = (a1 − a2)/(b2 − b1) mod n.
    Mémoire constante. Renvoie (k, nombre d'opérations de groupe).
    """
    rng = random.Random(seed)
    while True:
        coeffs = [(rng.randrange(n), rng.randrange(n)) for _ in range(r)]
        steps = [_add(curve, curve.mul(c, P), curve.mul(d, Q)) for c, d in coeffs]

        def walk(X, a, b):
            i = 0 if X is None else X[0] % r
            c, d = coeffs[i]
            return _add(curve, X, steps[i]), (a + c) % n, (b + d) % n

        a0, b0 = rng.randrange(n), rng.randrange(n)
        X0 = _add(curve, curve.mul(a0, P), curve.mul(b0, Q))
        x1, a1, b1 = X0, a0, b0           # tortue
        x2, a2, b2 = X0, a0, b0           # lièvre
        ops = 0
        while True:
            x1, a1, b1 = walk(x1, a1, b1)
            x2, a2, b2 = walk(*walk(x2, a2, b2))
            ops += 3
            if x1 == x2:
                break
        if (b2 - b1) % n == 0:            # collision inutilisable : on relance
            continue
        return (a1 - a2) * inv_mod(b2 - b1, n) % n, ops
