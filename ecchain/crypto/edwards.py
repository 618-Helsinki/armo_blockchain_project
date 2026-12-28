"""
Courbes d'Edwards tordues :  a·x² + y² = 1 + d·x²·y²  sur F_p, avec a = −1.

Pour Ed25519, d n'est pas un carré dans F_p et a = −1 en est un : la loi
d'addition ci-dessous est alors UNIFIÉE (la même formule sert au
doublement) et COMPLÈTE (elle est définie pour tous les couples de points,
élément neutre compris). Aucun cas particulier n'est à traiter, ce qui
supprime une source d'erreurs et de branchements dépendant des secrets.

Les points sont manipulés en coordonnées étendues (X, Y, Z, T) avec
x = X/Z, y = Y/Z et x·y = T/Z (Hisil, Wong, Carter, Dawson, 2008), comme
dans la RFC 8032, section 5.1.4. Le neutre est (0, 1, 1, 0).
"""

from __future__ import annotations

from .modular import inv_mod, pow_mod

IDENTITY = (0, 1, 1, 0)


class TwistedEdwardsCurve:
    """Courbe −x² + y² = 1 + d·x²y² sur F_p, de point de base B d'ordre premier L."""

    def __init__(self, name: str, p: int, d: int, bx: int, by: int,
                 L: int, h: int):
        self.name = name
        self.p = p
        self.d = d % p
        self.d2 = 2 * d % p
        self.B_affine = (bx, by)
        self.B = (bx, by, 1, bx * by % p)
        self.L = L
        self.h = h
        self.sqrt_m1 = pow_mod(2, (p - 1) // 4, p)    # racine carrée de −1
        self._base_table: list | None = None

    def __repr__(self) -> str:
        return f"<TwistedEdwardsCurve {self.name}>"

    # ------------------------------------------------------------------
    # Version affine (pédagogique)
    # ------------------------------------------------------------------

    def contains_affine(self, P) -> bool:
        x, y = P
        p = self.p
        return (-x * x + y * y - 1 - self.d * x * x * y * y) % p == 0

    def add_affine(self, P, Q):
        """
        Loi unifiée et complète, pour a = −1 :
            x3 = (x1·y2 + y1·x2) / (1 + d·x1x2y1y2)
            y3 = (y1·y2 + x1·x2) / (1 − d·x1x2y1y2)
        Les dénominateurs ne s'annulent jamais lorsque d n'est pas un carré.
        """
        p = self.p
        x1, y1 = P
        x2, y2 = Q
        t = self.d * x1 * x2 * y1 * y2 % p
        x3 = (x1 * y2 + y1 * x2) * inv_mod(1 + t, p) % p
        y3 = (y1 * y2 + x1 * x2) * inv_mod(1 - t, p) % p
        return (x3, y3)

    # ------------------------------------------------------------------
    # Coordonnées étendues
    # ------------------------------------------------------------------

    def to_extended(self, P):
        x, y = P
        return (x, y, 1, x * y % self.p)

    def to_affine(self, E):
        X, Y, Z, _ = E
        zi = inv_mod(Z, self.p)
        return (X * zi % self.p, Y * zi % self.p)

    def add(self, P, Q):
        """
        Addition en coordonnées étendues (RFC 8032, §5.1.4) :
            A = (Y1−X1)(Y2−X2), B = (Y1+X1)(Y2+X2), C = 2d·T1·T2, D = 2·Z1·Z2
            E = B−A, F = D−C, G = D+C, H = B+A
            X3 = E·F, Y3 = G·H, T3 = E·H, Z3 = F·G
        """
        p = self.p
        X1, Y1, Z1, T1 = P
        X2, Y2, Z2, T2 = Q
        A = (Y1 - X1) * (Y2 - X2) % p
        B = (Y1 + X1) * (Y2 + X2) % p
        C = T1 * self.d2 * T2 % p
        D = 2 * Z1 * Z2 % p
        E, F, G, H = B - A, D - C, D + C, B + A
        return (E * F % p, G * H % p, F * G % p, E * H % p)

    def double(self, P):
        """Doublement dédié (RFC 8032, §5.1.4), plus rapide que add(P, P)."""
        p = self.p
        X1, Y1, Z1, _ = P
        A = X1 * X1 % p
        B = Y1 * Y1 % p
        C = 2 * Z1 * Z1 % p
        H = A + B
        E = (H - (X1 + Y1) * (X1 + Y1)) % p
        G = A - B
        F = C + G
        return (E * F % p, G * H % p, F * G % p, E * H % p)

    def neg(self, P):
        X, Y, Z, T = P
        return ((-X) % self.p, Y, Z, (-T) % self.p)

    def equal(self, P, Q) -> bool:
        """Égalité projective : X1·Z2 = X2·Z1 et Y1·Z2 = Y2·Z1."""
        p = self.p
        X1, Y1, Z1, _ = P
        X2, Y2, Z2, _ = Q
        return (X1 * Z2 - X2 * Z1) % p == 0 and (Y1 * Z2 - Y2 * Z1) % p == 0

    def is_identity(self, P) -> bool:
        return self.equal(P, IDENTITY)

    # ------------------------------------------------------------------
    # Multiplication scalaire
    # ------------------------------------------------------------------

    def mul(self, k: int, P):
        """Double-and-add gauche-droite (k ≥ 0)."""
        R = IDENTITY
        for bit in bin(k)[2:]:
            R = self.double(R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def mul_ladder(self, k: int, P, bits: int = 256):
        """Échelle de Montgomery : une addition et un doublement par bit."""
        R0, R1 = IDENTITY, P
        for i in range(bits - 1, -1, -1):
            if (k >> i) & 1:
                R0, R1 = self.add(R0, R1), self.double(R1)
            else:
                R0, R1 = self.double(R0), self.add(R0, R1)
        return R0

    def _table(self) -> list:
        if self._base_table is None:
            table, P = [], self.B
            for _ in range(256):
                table.append(P)
                P = self.double(P)
            self._base_table = table
        return self._base_table

    def mul_base(self, k: int):
        """k·B via la table des 2^i·B (k réduit modulo L)."""
        k %= self.L
        table = self._table()
        R, i = IDENTITY, 0
        while k:
            if k & 1:
                R = self.add(R, table[i])
            k >>= 1
            i += 1
        return R

    def mul_add(self, u1: int, P, u2: int, Q):
        """
        [u1]P + [u2]Q par l'astuce de Shamir (Straus) : un seul parcours des
        bits, doublements partagés. Sert à la vérification EdDSA.
        """
        PQ = self.add(P, Q)
        R = IDENTITY
        for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
            R = self.double(R)
            b1, b2 = (u1 >> i) & 1, (u2 >> i) & 1
            if b1 and b2:
                R = self.add(R, PQ)
            elif b1:
                R = self.add(R, P)
            elif b2:
                R = self.add(R, Q)
        return R

    def mul_by_cofactor(self, P):
        """[8]P par trois doublements."""
        return self.double(self.double(self.double(P)))

    def is_small_order(self, P) -> bool:
        """Vrai si P appartient au sous-groupe de torsion d'ordre divisant 8."""
        return self.is_identity(self.mul_by_cofactor(P))

    # ------------------------------------------------------------------
    # Encodage RFC 8032 (§5.1.2 et §5.1.3)
    # ------------------------------------------------------------------

    def encode(self, P) -> bytes:
        """y sur 255 bits en petit-boutiste, bit de poids fort = parité de x."""
        x, y = self.to_affine(P)
        return (y | ((x & 1) << 255)).to_bytes(32, "little")

    def decode(self, data: bytes):
        """
        Décodage strict d'un point (RFC 8032, §5.1.3).
        De −x² + y² = 1 + d·x²y², on tire x² = (y² − 1) / (d·y² + 1).
        La racine se calcule en une exponentiation car p ≡ 5 (mod 8).
        """
        if len(data) != 32:
            raise ValueError("un point Ed25519 s'encode sur 32 octets")
        p = self.p
        v = int.from_bytes(data, "little")
        sign = v >> 255
        y = v & ((1 << 255) - 1)
        if y >= p:
            raise ValueError("encodage non canonique (y ≥ p)")
        u = (y * y - 1) % p
        w = (self.d * y * y + 1) % p
        # Candidat x = (u/w)^((p+3)/8) = u·w³·(u·w⁷)^((p−5)/8)
        w3 = w * w * w % p
        x = u * w3 * pow_mod(u * w3 * w3 * w, (p - 5) // 8, p) % p
        wx2 = w * x * x % p
        if wx2 == u:
            pass
        elif wx2 == (-u) % p:
            x = x * self.sqrt_m1 % p
        else:
            raise ValueError("y ne correspond à aucun point de la courbe")
        if x == 0 and sign == 1:
            raise ValueError("encodage invalide (x = 0 avec bit de signe 1)")
        if (x & 1) != sign:
            x = p - x
        return (x, y, 1, x * y % p)
