"""Blockchain : transactions multi-schéma, blocs, preuve de travail, validation."""

import json
from dataclasses import replace

import pytest

from ecchain.blockchain import (Blockchain, ChainConfig, Transaction,
                                ValidationError, Wallet)
from ecchain.blockchain.block import target_for
from ecchain.crypto.schemes import ECDSA_SECP256K1, ED25519

DIFF = 8


@pytest.fixture
def setup():
    alice = Wallet(ECDSA_SECP256K1, label="Alice")
    bob = Wallet(ED25519, label="Bob")
    carol = Wallet(ECDSA_SECP256K1, label="Carol")
    miner = Wallet(ED25519, label="Mineur")
    chain = Blockchain(ChainConfig(difficulty_bits=DIFF),
                       {alice.address: 1000, bob.address: 500})
    return chain, alice, bob, carol, miner


def test_genesis(setup):
    chain, alice, bob, *_ = setup
    assert chain.height == 0
    assert chain.balance(alice.address) == 1000 and chain.balance(bob.address) == 500
    assert chain.tip.header.meets_target()
    assert chain.validate_chain().valid


def test_mixed_schemes_in_one_block(setup):
    chain, alice, bob, carol, miner = setup
    chain.submit(alice.transfer(bob.address, 100, 0))
    chain.submit(bob.transfer(carol.address, 70, 0))
    chain.submit(alice.transfer(carol.address, 50, 1))
    block = chain.mine_block(miner.address)
    assert {tx.scheme for tx in block.transactions} == {"coinbase", ECDSA_SECP256K1, ED25519}
    assert chain.balance(alice.address) == 850
    assert chain.balance(bob.address) == 530
    assert chain.balance(carol.address) == 120
    assert chain.balance(miner.address) == chain.config.block_reward
    assert int.from_bytes(block.hash, "big") < target_for(DIFF)
    report = chain.validate_chain()
    assert report.valid and report.by_scheme[ECDSA_SECP256K1] == 2 and report.by_scheme[ED25519] == 1


def test_transaction_rules(setup):
    chain, alice, bob, carol, _ = setup
    with pytest.raises(ValidationError, match="solde insuffisant"):
        chain.submit(alice.transfer(bob.address, 5000, 0))
    with pytest.raises(ValidationError, match="nonce"):
        chain.submit(alice.transfer(bob.address, 1, 3))
    with pytest.raises(ValidationError, match="montant"):
        chain.submit(alice.transfer(bob.address, 0, 0))
    with pytest.raises(ValidationError, match="chain_id"):
        chain.submit(alice.transfer(bob.address, 1, 0, chain_id=99))
    tx = alice.transfer(bob.address, 10, 0)
    with pytest.raises(ValidationError, match="signature"):
        chain.submit(replace(tx, amount=11))                  # montant modifié après signature
    forged = replace(tx, sender_pubkey=carol.public_key)
    with pytest.raises(ValidationError, match="signature"):
        chain.submit(forged)                                  # usurpation d'expéditeur
    with pytest.raises(ValidationError, match="schéma"):
        chain.submit(replace(tx, scheme="rsa"))


def test_scheme_field_is_signed(setup):
    """Changer le champ « schéma » invalide la signature (il fait partie du message signé)."""
    chain, alice, bob, *_ = setup
    tx = alice.transfer(bob.address, 10, 0)
    assert tx.verify_with(chain.schemes[ECDSA_SECP256K1])
    assert replace(tx, scheme=ED25519).signing_payload() != tx.signing_payload()


@pytest.mark.parametrize("tamper", ["amount", "signature", "prev_hash", "pow_nonce",
                                    "merkle_root", "coinbase_reward", "drop_block"])
def test_tampering_is_detected(setup, tamper):
    chain, alice, bob, carol, miner = setup
    for i in range(2):
        chain.submit(alice.transfer(bob.address, 10 + i, i))
        chain.mine_block(miner.address)
    assert chain.validate_chain().valid
    b1 = chain.blocks[1]
    if tamper == "amount":
        b1.transactions[1].amount = 999
    elif tamper == "signature":
        sig = b1.transactions[1].signature
        b1.transactions[1].signature = sig[:-1] + bytes([sig[-1] ^ 1])
    elif tamper == "prev_hash":
        chain.blocks[2].header.prev_hash = b"\x11" * 32
    elif tamper == "pow_nonce":
        b1.header.nonce += 1
    elif tamper == "merkle_root":
        b1.header.merkle_root = b"\x00" * 32
    elif tamper == "coinbase_reward":
        b1.transactions[0].amount = 10_000
    elif tamper == "drop_block":
        del chain.blocks[1]
    report = chain.validate_chain()
    assert not report.valid, tamper
    assert report.errors[0][0] in (1, 2)


def test_signature_tamper_detected_even_with_recomputed_merkle_and_pow(setup):
    """Un mineur malhonnête recalcule Merkle et PoW : la signature trahit la fraude."""
    chain, alice, bob, carol, miner = setup
    chain.submit(alice.transfer(bob.address, 10, 0))
    chain.mine_block(miner.address)
    b1 = chain.blocks[-1]
    b1.transactions[1].recipient = carol.address              # détournement
    b1.header.merkle_root = b1.compute_merkle_root()
    b1.header.mine()
    report = chain.validate_chain()
    assert not report.valid and "signature invalide" in report.errors[0][1]


def test_rejects_block_from_other_node_with_invalid_tx(setup):
    chain, alice, bob, carol, miner = setup
    other = Blockchain(ChainConfig(difficulty_bits=DIFF), chain.allocations)
    chain.submit(alice.transfer(bob.address, 10, 0))
    good = chain.mine_block(miner.address)
    other.add_block(good)                                     # même bloc accepté par un pair
    assert other.tip.hash == chain.tip.hash
    bad = replace(good, transactions=list(good.transactions))
    with pytest.raises(ValidationError):
        Blockchain(ChainConfig(difficulty_bits=DIFF + 1), chain.allocations).add_block(bad)


def test_reference_backend_validates_scratch_signatures(setup):
    pytest.importorskip("coincurve")
    pytest.importorskip("nacl")
    chain, alice, bob, carol, miner = setup
    chain.submit(alice.transfer(bob.address, 10, 0))
    chain.submit(bob.transfer(alice.address, 5, 0))
    chain.mine_block(miner.address)
    ref = Blockchain(replace(chain.config, backend="reference"), chain.allocations)
    assert ref.validate_chain(chain.blocks).valid


def test_json_export_roundtrip(setup):
    chain, alice, bob, carol, miner = setup
    chain.submit(alice.transfer(bob.address, 10, 0))
    chain.mine_block(miner.address)
    data = json.loads(chain.to_json())
    tx = Transaction.from_dict(data["blocks"][1]["transactions"][1])
    assert tx.verify_with(chain.schemes[ECDSA_SECP256K1])
    assert data["blocks"][1]["hash"] == chain.blocks[1].hash.hex()


def test_mempool_rejects_double_spend(setup):
    chain, alice, bob, carol, _ = setup
    chain.submit(alice.transfer(bob.address, 600, 0))
    with pytest.raises(ValidationError, match="solde insuffisant"):
        chain.submit(alice.transfer(carol.address, 600, 1))
