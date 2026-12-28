"""
Arithmétique modulaire de base, écrite sans bibliothèque.

Toutes les opérations sur les corps finis F_p et sur les anneaux Z/nZ du
projet passent par ce module : inverse modulaire (Euclide étendu),
exponentiation (square-and-multiply), symbole de Legendre, racine carrée
modulaire (Tonelli-Shanks et cas particuliers) et test de primalité de
Miller-Rabin (repris du devoir d'arithmétique modulaire).

Seuls les opérateurs entiers natifs de Python (+, -, *, //, %, décalages)
sont utilisés : aucun appel à pow(a, -1, m) ni à une bibliothèque externe.
"""

from __future__ import annotations

import secrets


# ---------------------------------------------------------------------------
# Euclide étendu et inverse modulaire
# ---------------------------------------------------------------------------

def egcd(a: int, b: int) -> tuple[int, int, int]:
    """
    Algorithme d'Euclide étendu (version itérative).

    Renvoie (g, u, v) tels que u·a + v·b = g = pgcd(a, b).
    Invariant : à chaque tour, old_r = u0·a0 + v0·b0 et r = u1·a0 + v1·b0.
    """
    u0, u1 = 1, 0
    v0, v1 = 0, 1
    while b:
        q, r = divmod(a, b)
        a, b = b, r
        u0, u1 = u1, u0 - q * u1
        v0, v1 = v1, v0 - q * v1
    return a, u0, v0


def inv_mod(a: int, m: int) -> int:
    """
    Inverse de a modulo m par Euclide étendu.

    Lève ZeroDivisionError si a n'est pas inversible (pgcd(a, m) ≠ 1).
    Seul le coefficient de Bézout de a est suivi, ce qui économise
    la moitié des multiplications par rapport à egcd().
    """
    a %= m
    if a == 0:
        raise ZeroDivisionError("0 n'est pas inversible")
    r0, r1 = m, a
    u0, u1 = 0, 1
    while r1:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        u0, u1 = u1, u0 - q * u1
    if r0 != 1:
        raise ZeroDivisionError(f"{a} n'est pas inversible modulo {m}")
    return u0 % m


# ---------------------------------------------------------------------------
# Exponentiation modulaire : square-and-multiply
# ---------------------------------------------------------------------------

def pow_mod(base: int, exp: int, mod: int) -> int:
    """
    Exponentiation modulaire rapide, version gauche-droite.

    On parcourt les bits de l'exposant du poids fort au poids faible :
    à chaque bit on élève au carré, et si le bit vaut 1 on multiplie
    par la base. Coût : ⌊log2 e⌋ carrés et wt(e) − 1 multiplications.
    Un exposant négatif est traité via l'inverse modulaire.
    """
    if mod == 1:
        return 0
    if exp < 0:
        return pow_mod(inv_mod(base, mod), -exp, mod)
    base %= mod
    result = 1
    for bit in bin(exp)[2:]:
        result = result * result % mod
        if bit == "1":
            result = result * base % mod
    return result


# ---------------------------------------------------------------------------
# Résidus quadratiques et racines carrées
# ---------------------------------------------------------------------------

def legendre(a: int, p: int) -> int:
    """Symbole de Legendre (a/p) par le critère d'Euler : 1, −1 ou 0."""
    t = pow_mod(a, (p - 1) // 2, p)
    return -1 if t == p - 1 else t


def sqrt_mod(a: int, p: int) -> int | None:
    """
    Racine carrée de a modulo le premier impair p, ou None si a n'est
    pas un carré.

    - p ≡ 3 (mod 4) : x = a^((p+1)/4)                (secp256k1, P-256)
    - p ≡ 5 (mod 8) : méthode d'Atkin                 (Ed25519)
    - sinon         : algorithme de Tonelli-Shanks    (courbes jouets)
    """
    a %= p
    if a == 0:
        return 0
    if legendre(a, p) != 1:
        return None

    if p % 4 == 3:
        x = pow_mod(a, (p + 1) // 4, p)
    elif p % 8 == 5:
        v = pow_mod(2 * a, (p - 5) // 8, p)
        i = 2 * a * v * v % p          # i est une racine carrée de −1
        x = a * v * (i - 1) % p
    else:
        x = _tonelli_shanks(a, p)

    assert x * x % p == a
    return x


def _tonelli_shanks(a: int, p: int) -> int:
    """Tonelli-Shanks : p − 1 = Q·2^S avec Q impair."""
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while legendre(z, p) != -1:        # un non-résidu quadratique
        z += 1
    m, c = s, pow_mod(z, q, p)
    t, r = pow_mod(a, q, p), pow_mod(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow_mod(c, 1 << (m - i - 1), p)
        m, c = i, b * b % p
        t, r = t * c % p, r * b % p
    return r


# ---------------------------------------------------------------------------
# Primalité (Miller-Rabin, repris du devoir)
# ---------------------------------------------------------------------------

_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """
    Test de Miller-Rabin. Probabilité d'erreur ≤ 4^(−rounds) pour un
    composé. Sert à vérifier que p, n et L sont bien premiers et à
    générer les courbes jouets du module ecdlp.
    """
    if n < 2:
        return False
    for sp in _SMALL_PRIMES:
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow_mod(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


# ---------------------------------------------------------------------------
# Aléa
# ---------------------------------------------------------------------------

def random_scalar(n: int) -> int:
    """Scalaire uniforme dans [1, n − 1], tiré par le CSPRNG du système."""
    return 1 + secrets.randbelow(n - 1)
