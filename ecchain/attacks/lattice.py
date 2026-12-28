"""
Réduction de réseaux euclidiens : algorithme LLL en arithmétique entière.

Version « intégrale » de l'algorithme 2.6.7 de H. Cohen (A Course in
Computational Algebraic Number Theory) : les coefficients de Gram-Schmidt
sont maintenus sous forme d'entiers (d_i et λ_{i,j}), toutes les divisions
étant exactes. On évite ainsi les flottants, insuffisants pour des
entrées de 512 bits, et les fractions, trop lentes.

Paramètre δ = 99/100 (réduction plus forte que le δ = 3/4 historique).
"""

from __future__ import annotations


def lll_reduce(basis: list[list[int]], delta_num: int = 99,
               delta_den: int = 100) -> list[list[int]]:
    n = len(basis)
    b = [None] + [list(v) for v in basis]          # indices 1..n
    d = [1] + [0] * n                              # d_0 = 1
    lam = [[0] * (n + 1) for _ in range(n + 1)]

    def dot(u, v):
        return sum(x * y for x, y in zip(u, v))

    def red(k, l):
        if 2 * abs(lam[k][l]) > d[l]:
            q = (2 * lam[k][l] + d[l]) // (2 * d[l])   # entier le plus proche
            b[k] = [x - q * y for x, y in zip(b[k], b[l])]
            lam[k][l] -= q * d[l]
            for i in range(1, l):
                lam[k][i] -= q * lam[l][i]

    def swap(k, kmax):
        b[k], b[k - 1] = b[k - 1], b[k]
        for j in range(1, k - 1):
            lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
        la = lam[k][k - 1]
        B = (d[k - 2] * d[k] + la * la) // d[k - 1]
        for i in range(k + 1, kmax + 1):
            t = lam[i][k]
            lam[i][k] = (d[k] * lam[i][k - 1] - la * t) // d[k - 1]
            lam[i][k - 1] = (B * t + la * lam[i][k]) // d[k]
        d[k - 1] = B

    k, kmax = 2, 1
    d[1] = dot(b[1], b[1])
    while k <= n:
        if k > kmax:                                   # Gram-Schmidt incrémental
            kmax = k
            for j in range(1, k + 1):
                u = dot(b[k], b[j])
                for i in range(1, j):
                    u = (d[i] * u - lam[k][i] * lam[j][i]) // d[i - 1]
                if j < k:
                    lam[k][j] = u
                else:
                    if u == 0:
                        raise ValueError("vecteurs liés")
                    d[k] = u
        red(k, k - 1)
        # Condition de Lovász (forme entière) : δ·d_{k-1}² ≤ d_k·d_{k-2} + λ²
        if delta_den * d[k] * d[k - 2] < delta_num * d[k - 1] ** 2 - delta_den * lam[k][k - 1] ** 2:
            swap(k, kmax)
            k = max(2, k - 1)
        else:
            for l in range(k - 2, 0, -1):
                red(k, l)
            k += 1
    return [b[i] for i in range(1, n + 1)]
