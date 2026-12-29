"""Arbre de Merkle et preuves d'inclusion."""

import pytest

from ecchain.blockchain.merkle import MerkleTree, leaf_hash


@pytest.mark.parametrize("n", list(range(1, 18)) + [100])
def test_every_inclusion_proof_verifies(n):
    leaves = [b"tx-%d" % i for i in range(n)]
    tree = MerkleTree(leaves)
    for i, leaf in enumerate(leaves):
        proof = tree.proof(i)
        assert len(proof) <= max(1, (n - 1).bit_length())
        assert MerkleTree.verify_proof(leaf, proof, tree.root)
        assert not MerkleTree.verify_proof(leaf + b"!", proof, tree.root)


def test_root_is_order_sensitive_and_deterministic():
    a = MerkleTree([b"a", b"b", b"c"]).root
    assert a == MerkleTree([b"a", b"b", b"c"]).root
    assert a != MerkleTree([b"b", b"a", b"c"]).root


def test_no_duplicate_last_leaf_collision():
    """CVE-2012-2459 : [a, b, c] et [a, b, c, c] ont la même racine chez Bitcoin, pas ici."""
    assert MerkleTree([b"a", b"b", b"c"]).root != MerkleTree([b"a", b"b", b"c", b"c"]).root


def test_domain_separation():
    """Une feuille ne peut pas se faire passer pour un nœud interne."""
    t = MerkleTree([b"x", b"y"])
    forged = t.levels[0][0] + t.levels[0][1]
    assert leaf_hash(forged) != t.root
