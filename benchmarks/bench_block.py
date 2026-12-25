from __future__ import annotations

import statistics
import sys
import time
from dataclasses import replace

from common import save

from ecchain.blockchain import Blockchain, ChainConfig, Wallet
from ecchain.blockchain.block import BlockHeader
from ecchain.crypto.hashing import sha256d
from ecchain.crypto.schemes import ECDSA_SECP256K1, ED25519

QUICK = "--quick" in sys.argv
N_TX = 60 if QUICK else 200
REPEATS = 2 if QUICK else 5


def build_block(mix: str, n_tx: int):
    
    senders = {ECDSA_SECP256K1: [Wallet(ECDSA_SECP256K1) for _ in range(10)],
               ED25519: [Wallet(ED25519) for _ in range(10)]}
    alloc = {w.address: 10**9 for ws in senders.values() for w in ws}
    cfg = ChainConfig(difficulty_bits=8)
    chain = Blockchain(cfg, alloc)
    sink = Wallet(ED25519).address
    for i in range(n_tx):
        scheme = {"ECDSA": ECDSA_SECP256K1, "Ed25519": ED25519}.get(mix) \
            or (ECDSA_SECP256K1 if i % 2 == 0 else ED25519)
        w = senders[scheme][i % 10]
        chain.submit(w.transfer(sink, 1 + i, chain.next_nonce(w.address)))
    block = chain.mine_block(Wallet(ED25519).address)
    return cfg, alloc, block


def validation_throughput() -> list[dict]:
    rows = []
    for mix in ("ECDSA", "Ed25519", "mixte 50/50"):
        cfg, alloc, block = build_block(mix, N_TX)
        for backend in ("scratch", "reference"):
            node_cfg = replace(cfg, backend=backend)
            times, no_sig = [], []
            for _ in range(REPEATS):
                node = Blockchain(node_cfg, alloc)
                t0 = time.perf_counter()
                node.validate_block(block, node.tip, node.state, verify_signatures=True)
                times.append(time.perf_counter() - t0)
                t0 = time.perf_counter()
                node.validate_block(block, node.tip, node.state, verify_signatures=False)
                no_sig.append(time.perf_counter() - t0)
            t, t0 = statistics.median(times), statistics.median(no_sig)
            row = {"mix": mix, "backend": backend, "transactions": N_TX,
                   "block_bytes": block.size(), "validation_s": t,
                   "without_signatures_s": t0, "tx_per_s": N_TX / t,
                   "signature_share": (t - t0) / t}
            rows.append(row)
            print(f"{mix:12s} {backend:10s} {N_TX} tx  {t * 1000:9.1f} ms  "
                  f"{row['tx_per_s']:9.0f} tx/s  signatures {100 * row['signature_share']:.1f} %",
                  flush=True)
    return rows


def proof_of_work() -> dict:
    prefix = b"\x00" * 85
    n = 200_000
    t0 = time.perf_counter()
    for i in range(n):
        sha256d(prefix + i.to_bytes(4, "big"))
    rate = n / (time.perf_counter() - t0)
    rows = []
    for bits in (8, 12, 16, 18):
        trials = 30 if bits <= 12 else (12 if QUICK else 25)
        if bits == 18:
            trials = 4 if QUICK else 10
        attempts, secs = [], []
        for t in range(trials):
            h = BlockHeader(1, 1, bytes(32), bytes([t % 256]) * 32, 1_700_000_000 + t, bits)
            s = time.perf_counter()
            attempts.append(h.mine())
            secs.append(time.perf_counter() - s)
        rows.append({"difficulty_bits": bits, "expected_attempts": 2**bits,
                     "mean_attempts": statistics.fmean(attempts),
                     "mean_seconds": statistics.fmean(secs), "trials": trials})
        print(f"difficulté {bits:2d} bits : {statistics.fmean(attempts):10.0f} essais en moyenne "
              f"(attendu {2**bits}), {statistics.fmean(secs):.3f} s", flush=True)
    return {"hash_rate_per_s": rate, "difficulties": rows}


if __name__ == "__main__":
    v = validation_throughput()
    p = proof_of_work()
    print(save("block", {"validation": v, "pow": p}))
