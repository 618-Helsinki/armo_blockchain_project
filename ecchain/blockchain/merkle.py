"""
Arbre de Merkle (SHA-256), avec preuves d'inclusion.

Séparation de domaine (comme la RFC 6962) :
    feuille        H(0x00 ‖ donnée)
    nœud interne   H(0x01 ‖ gauche ‖ droite)
Une feuille ne peut donc jamais être confondue avec un nœud interne
(attaque par seconde préimage).

Un nœud orphelin, en fin de niveau impair, remonte tel quel au niveau
supérieur. On évite ainsi la duplication du dernier élément pratiquée par
Bitcoin, à l'origine de la vulnérabilité CVE-2012-2459 : deux listes de
transactions différentes, [a, b, c] et [a, b, c, c], y ont la même racine.
"""

from __future__ import annotations

from ..crypto.hashing import sha256

EMPTY_ROOT = sha256(b"")


def leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


class MerkleTree:
    def __init__(self, leaves: list[bytes]):
        self.levels: list[list[bytes]] = [[leaf_hash(x) for x in leaves]]
        while len(self.levels[-1]) > 1:
            cur = self.levels[-1]
            nxt = [node_hash(cur[i], cur[i + 1]) for i in range(0, len(cur) - 1, 2)]
            if len(cur) % 2:
                nxt.append(cur[-1])           # le nœud orphelin remonte
            self.levels.append(nxt)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0] if self.levels[0] else EMPTY_ROOT

    def proof(self, index: int) -> list[tuple[str, bytes]]:
        """Chemin d'authentification : liste de (côté du frère, empreinte du frère)."""
        path = []
        for level in self.levels[:-1]:
            sibling = index ^ 1
            if sibling < len(level):
                path.append(("L" if sibling < index else "R", level[sibling]))
            index //= 2
        return path

    @staticmethod
    def verify_proof(data: bytes, proof: list[tuple[str, bytes]], root: bytes) -> bool:
        """Recalcule la racine depuis la feuille : O(log n) hachages."""
        h = leaf_hash(data)
        for side, sib in proof:
            h = node_hash(sib, h) if side == "L" else node_hash(h, sib)
        return h == root
