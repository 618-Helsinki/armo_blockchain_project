"""
Courbes elliptiques sous forme de Weierstrass courte :  y² = x³ + a·x + b  sur F_p.

Trois représentations des points coexistent, du plus pédagogique au plus
rapide :

1. Affine (x, y), le point à l'infini O étant noté None.
   Chaque addition coûte une inversion modulaire, l'opération la plus
   chère sur F_p. Sert de référence et de base de comparaison.

2. Jacobienne (X, Y, Z) avec x = X/Z², y = Y/Z³. O s'écrit (1, 1, 0).
   Les inversions disparaissent des boucles : une seule est faite à la fin,
   pour revenir en affine.

3. Table précalculée des 2^i·G pour les multiplications par le point de
   base (génération de clé, signature) : plus aucun doublement.

La loi de groupe de Weierstrass n'est pas unifiée : l'addition doit
traiter à part P = Q (doublement), P = −Q (résultat O) et O lui-même.
C'est l'une des différences majeures avec les courbes d'Edwards.
"""

from __future__ import annotations

from .modular import inv_mod, sqrt_mod

Affine = "tuple[int, int] | None"
Jacobian = "tuple[int, int, int]"

INFINITY_J = (1, 1, 0)


class WeierstrassCurve:
    """Courbe y² = x³ + a·x + b sur F_p, de point de base G d'ordre premier n."""

    def __init__(self, name: str, p: int, a: int, b: int,
                 gx: int, gy: int, n: int, h: int = 1):
        self.name = name
        self.p = p
        self.a = a % p
        self.b = b % p
        self.G = (gx, gy)
        self.n = n
        self.h = h
        self.byte_len = (p.bit_length() + 7) // 8
        self._a_is_zero = self.a == 0
        self._a_is_minus3 = self.a == p - 3
        self._base_table: list | None = None

    def __repr__(self) -> str:
        return f"<WeierstrassCurve {self.name}>"

    # ------------------------------------------------------------------
    # Appartenance et opposé
    # ------------------------------------------------------------------

    def contains(self, P) -> bool:
        """Vérifie que P est O ou satisfait l'équation de la courbe."""
        if P is None:
            return True
        x, y = P
        p = self.p
        if not (0 <= x < p and 0 <= y < p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % p == 0

    def neg(self, P):
        if P is None:
            return None
        return (P[0], (-P[1]) % self.p)

    # ------------------------------------------------------------------
    # 1. Arithmétique affine (une inversion par opération)
    # ------------------------------------------------------------------

    def add_affine(self, P, Q):
        """
        Loi de groupe en affine, avec ses cas particuliers :
          - P = O ou Q = O : élément neutre ;
          - x1 = x2 et y1 = −y2 : P + Q = O ;
          - P = Q : pente de la tangente λ = (3x² + a) / 2y ;
          - sinon : pente de la sécante λ = (y2 − y1) / (x2 − x1).
        Puis x3 = λ² − x1 − x2 et y3 = λ(x1 − x3) − y1.
        """
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            lam = (3 * x1 * x1 + self.a) * inv_mod(2 * y1, p) % p
        else:
            lam = (y2 - y1) * inv_mod(x2 - x1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def mul_affine(self, k: int, P):
        """Double-and-add droite-gauche en coordonnées affines."""
        if k < 0:
            k, P = -k, self.neg(P)
        R, addend = None, P
        while k:
            if k & 1:
                R = self.add_affine(R, addend)
            addend = self.add_affine(addend, addend)
            k >>= 1
        return R

    # ------------------------------------------------------------------
    # 2. Arithmétique jacobienne (aucune inversion dans les boucles)
    # ------------------------------------------------------------------

    @staticmethod
    def to_jacobian(P):
        return INFINITY_J if P is None else (P[0], P[1], 1)

    def to_affine(self, J):
        X, Y, Z = J
        if Z == 0:
            return None
        p = self.p
        zi = inv_mod(Z, p)
        zi2 = zi * zi % p
        return (X * zi2 % p, Y * zi2 * zi % p)

    def jac_double(self, J):
        """
        Doublement jacobien :
            S = 4·X·Y²,  M = 3·X² + a·Z⁴
            X' = M² − 2S,  Y' = M(S − X') − 8Y⁴,  Z' = 2·Y·Z
        Pour a = 0 (secp256k1) M = 3X² ; pour a = −3 (P-256)
        M = 3(X − Z²)(X + Z²).
        """
        X, Y, Z = J
        if Z == 0 or Y == 0:
            return INFINITY_J
        p = self.p
        YY = Y * Y % p
        S = 4 * X * YY % p
        if self._a_is_zero:
            M = 3 * X * X % p
        elif self._a_is_minus3:
            ZZ = Z * Z % p
            M = 3 * (X - ZZ) * (X + ZZ) % p
        else:
            ZZ = Z * Z % p
            M = (3 * X * X + self.a * ZZ * ZZ) % p
        X3 = (M * M - 2 * S) % p
        Y3 = (M * (S - X3) - 8 * YY * YY) % p
        Z3 = 2 * Y * Z % p
        return (X3, Y3, Z3)

    def jac_add(self, J1, J2):
        """Addition de deux points jacobiens (formule add-1998-cmo-2)."""
        X1, Y1, Z1 = J1
        X2, Y2, Z2 = J2
        if Z1 == 0:
            return J2
        if Z2 == 0:
            return J1
        p = self.p
        Z1Z1 = Z1 * Z1 % p
        Z2Z2 = Z2 * Z2 % p
        U1 = X1 * Z2Z2 % p
        U2 = X2 * Z1Z1 % p
        S1 = Y1 * Z2 * Z2Z2 % p
        S2 = Y2 * Z1 * Z1Z1 % p
        H = (U2 - U1) % p
        R = (S2 - S1) % p
        if H == 0:                       # même abscisse : cas particuliers
            return self.jac_double(J1) if R == 0 else INFINITY_J
        HH = H * H % p
        HHH = H * HH % p
        V = U1 * HH % p
        X3 = (R * R - HHH - 2 * V) % p
        Y3 = (R * (V - X3) - S1 * HHH) % p
        Z3 = H * Z1 * Z2 % p
        return (X3, Y3, Z3)

    def jac_add_affine(self, J1, Q):
        """Addition mixte J1 (jacobien) + Q (affine, Z = 1) : 3 multiplications de moins."""
        if Q is None:
            return J1
        X1, Y1, Z1 = J1
        if Z1 == 0:
            return (Q[0], Q[1], 1)
        p = self.p
        x2, y2 = Q
        Z1Z1 = Z1 * Z1 % p
        U2 = x2 * Z1Z1 % p
        S2 = y2 * Z1 * Z1Z1 % p
        H = (U2 - X1) % p
        R = (S2 - Y1) % p
        if H == 0:
            return self.jac_double(J1) if R == 0 else INFINITY_J
        HH = H * H % p
        HHH = H * HH % p
        V = X1 * HH % p
        X3 = (R * R - HHH - 2 * V) % p
        Y3 = (R * (V - X3) - Y1 * HHH) % p
        Z3 = H * Z1 % p
        return (X3, Y3, Z3)

    # ------------------------------------------------------------------
    # Multiplication scalaire
    # ------------------------------------------------------------------

    def mul(self, k: int, P):
        """
        k·P par double-and-add gauche-droite en jacobien.

        Le nombre d'additions dépend du poids de Hamming de k : c'est la
        source de la fuite temporelle étudiée dans attacks/timing.py.
        """
        if P is None or k == 0:
            return None
        if k < 0:
            k, P = -k, self.neg(P)
        R = INFINITY_J
        for bit in bin(k)[2:]:
            R = self.jac_double(R)
            if bit == "1":
                R = self.jac_add_affine(R, P)
        return self.to_affine(R)

    def mul_ladder(self, k: int, P, bits: int | None = None):
        """
        Échelle de Montgomery : à chaque bit, exactement une addition et un
        doublement, quel que soit le bit. La séquence d'opérations ne dépend
        plus de k (elle dépend seulement de `bits`, fixé à la taille de n).
        """
        if P is None:
            return None
        bits = bits or self.n.bit_length()
        R0, R1 = INFINITY_J, self.to_jacobian(P)
        for i in range(bits - 1, -1, -1):
            if (k >> i) & 1:
                R0 = self.jac_add(R0, R1)
                R1 = self.jac_double(R1)
            else:
                R1 = self.jac_add(R0, R1)
                R0 = self.jac_double(R0)
        return self.to_affine(R0)

    def _table(self) -> list:
        """Table des 2^i·G (affines), calculée une seule fois par courbe."""
        if self._base_table is None:
            table, J = [], self.to_jacobian(self.G)
            for _ in range(self.n.bit_length() + 1):
                table.append(self.to_affine(J))
                J = self.jac_double(J)
            self._base_table = table
        return self._base_table

    def mul_base(self, k: int):
        """
        k·G à l'aide de la table des 2^i·G : k·G = Σ_{k_i = 1} 2^i·G.
        Environ 128 additions mixtes et aucun doublement pour 256 bits.
        """
        k %= self.n
        if k == 0:
            return None
        table = self._table()
        R, i = INFINITY_J, 0
        while k:
            if k & 1:
                R = self.jac_add_affine(R, table[i])
            k >>= 1
            i += 1
        return self.to_affine(R)

    def mul_add(self, u1: int, u2: int, Q):
        """
        u1·G + u2·Q par l'astuce de Shamir (Straus) : les deux scalaires
        sont parcourus ensemble, ce qui partage les doublements.
        C'est l'opération dominante de la vérification ECDSA.
        """
        G = self.G
        GQ = self.add_affine(G, Q)
        R = INFINITY_J
        for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
            R = self.jac_double(R)
            b1, b2 = (u1 >> i) & 1, (u2 >> i) & 1
            if b1 and b2:
                R = self.jac_add_affine(R, GQ)
            elif b1:
                R = self.jac_add_affine(R, G)
            elif b2:
                R = self.jac_add_affine(R, Q)
        return self.to_affine(R)

    # ------------------------------------------------------------------
    # Encodage SEC1 des points
    # ------------------------------------------------------------------

    def encode_point(self, P, compressed: bool = True) -> bytes:
        """SEC1 : 02/03 ‖ x (compressé, 33 o) ou 04 ‖ x ‖ y (65 o)."""
        if P is None:
            raise ValueError("le point à l'infini n'a pas d'encodage")
        x, y = P
        L = self.byte_len
        if compressed:
            return bytes([2 + (y & 1)]) + x.to_bytes(L, "big")
        return b"\x04" + x.to_bytes(L, "big") + y.to_bytes(L, "big")

    def decode_point(self, data: bytes):
        """Décode un point SEC1 et vérifie qu'il est sur la courbe."""
        L, p = self.byte_len, self.p
        if len(data) == 1 + L and data[0] in (2, 3):
            x = int.from_bytes(data[1:], "big")
            if x >= p:
                raise ValueError("abscisse hors de F_p")
            y = sqrt_mod(x * x * x + self.a * x + self.b, p)
            if y is None:
                raise ValueError("abscisse sans point sur la courbe")
            if (y & 1) != (data[0] & 1):
                y = p - y
            P = (x, y)
        elif len(data) == 1 + 2 * L and data[0] == 4:
            P = (int.from_bytes(data[1:1 + L], "big"),
                 int.from_bytes(data[1 + L:], "big"))
        else:
            raise ValueError("encodage SEC1 invalide")
        if not self.contains(P):
            raise ValueError("point hors de la courbe")
        return P
