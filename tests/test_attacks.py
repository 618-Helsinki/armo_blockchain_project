"""Chaque attaque réussit sans sa contre-mesure et échoue avec."""

import pytest

from ecchain.attacks import (biased_nonce, eddsa_misuse, malleability,
                             nonce_reuse, replay, timing)
from ecchain.crypto.curves import ED25519


def test_nonce_reuse_on_chain():
    r = nonce_reuse.chain_scenario(difficulty_bits=6)
    assert r["reused_r_pairs"] == 1 and r["key_recovered"]
    assert r["victim_balance"] == 0 and r["attacker_balance"] == r["stolen_amount"] > 0
    assert r["chain_valid"]          # la fraude est indétectable par le consensus


def test_rfc6979_never_reuses():
    r = nonce_reuse.rfc6979_prevents_reuse(60)
    assert r["distinct_r"] == r["signatures"]


@pytest.mark.parametrize("zero_msb,m", [(128, 3), (64, 5), (32, 10)])
def test_biased_nonce_lattice(zero_msb, m):
    assert biased_nonce.run_experiment(zero_msb, m, trials=2)["success"] == 2


def test_biased_nonce_needs_enough_signatures():
    assert biased_nonce.run_experiment(64, 2, trials=2)["success"] == 0


def test_malleability():
    c = malleability.crypto_level()
    assert c["ecdsa_malleated_valid_without_low_s"] and not c["ecdsa_malleated_valid_with_low_s"]
    assert c["ed25519_malleated_valid_without_S_check"] and not c["ed25519_malleated_valid_with_S_check"]
    naive = malleability.chain_scenario(protected=False, difficulty_bits=6)
    assert naive["txid_original"] != naive["txid_twin"] and len(naive["accepted"]) == 2
    safe = malleability.chain_scenario(protected=True, difficulty_bits=6)
    assert safe["accepted"] == ["originale"] and safe["txid_original"] == safe["txid_twin"]


def test_replay_policies():
    res = {p: replay.scenario(p, difficulty_bits=6) for p in replay.POLICIES}
    none, dedupe, nonce_only, full = res.values()
    assert none["exact_replay"] == "acceptée" and none["alice_balance"] == 10
    assert dedupe["exact_replay"].startswith("refusée") and dedupe["malleated_replay"] == "acceptée"
    assert nonce_only["exact_replay"].startswith("refusée") and nonce_only["malleated_replay"].startswith("refusée")
    assert full["alice_balance"] == 70
    assert replay.cross_chain(False, 6)["outcome"] == "acceptée"
    assert replay.cross_chain(True, 6)["outcome"].startswith("refusée")


def test_eddsa_properties_and_misuse():
    det = eddsa_misuse.deterministic_nonce_check(40)
    assert det["distinct_R"] == 40 and det["same_message_same_signature"]
    dpk = eddsa_misuse.double_pubkey_attack()
    assert dpk["same_R"] and dpk["scalar_recovered"] and dpk["forgery_verifies"]
    uni = eddsa_misuse.universal_forgery()
    assert uni["same_signature_valid_for_two_messages_lax"] and uni["rejected_by_strict_verifier"]


def test_torsion_subgroup_is_cyclic_of_order_8():
    orders = sorted(o for _, o in eddsa_misuse.small_order_points())
    assert orders == [1, 2, 4, 4, 8, 8, 8, 8]
    for enc, _ in eddsa_misuse.small_order_points():
        assert ED25519.is_small_order(ED25519.decode(enc))


def test_consensus_split():
    r = eddsa_misuse.consensus_split(difficulty_bits=6)
    assert r["split"] and r["verdicts"]["cofactorisé"] == "accepté"
    assert r["verdicts"]["sans cofacteur"].startswith("rejeté")


def test_operation_counts_leak_hamming_weight():
    """Comptage exact (déterministe) : le double-and-add fait wt(k) − 1
    additions, l'échelle de Montgomery en fait autant que de bits, toujours."""
    import random
    rng = random.Random(1)
    for w in (16, 128, 240):
        k = timing.scalar_with_weight(256, w, rng)
        c = timing.operation_counts(k)
        assert c["mul"]["additions"] == w
        assert c["mul"]["doublements"] == 256
        assert c["mul_ladder"]["additions"] == 256
        assert c["mul_ladder"]["doublements"] == 256
