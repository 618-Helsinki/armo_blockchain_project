from __future__ import annotations

import os
import random
import sys

from common import interleaved, save, time_op

from ecchain.blockchain import Wallet
from ecchain.crypto import ecdsa
from ecchain.crypto.curves import ED25519, SECP256K1
from ecchain.crypto.modular import inv_mod, pow_mod
from ecchain.crypto.schemes import ECDSA_SECP256K1, ED25519 as ED, all_implementations

QUICK = "--quick" in sys.argv
ROUNDS = 4 if QUICK else 12
N_PY, N_NATIVE = (5, 50) if QUICK else (25, 400)     


def bench_implementations() -> list[dict]:
    
    msg = os.urandom(150)                   
    impls = all_implementations()
    benches, sizes_per_round, meta = {}, {}, {}
    for idx, impl in enumerate(impls):
        sk, pk = impl.generate_keypair()
        sig = impl.sign(sk, msg)
        n = N_PY if "Python" in impl.implementation else N_NATIVE
        for op, fn in (("keygen", impl.generate_keypair),
                       ("sign", lambda impl=impl, sk=sk: impl.sign(sk, msg)),
                       ("verify", lambda impl=impl, pk=pk, sig=sig: impl.verify(pk, msg, sig))):
            benches[(idx, op)] = fn
            sizes_per_round[(idx, op)] = n
        meta[idx] = impl
    stats = interleaved(benches, sizes_per_round, rounds=ROUNDS)
    rows = []
    for idx, impl in meta.items():
        row = {"scheme": impl.scheme, "implementation": impl.implementation,
               **{op: stats[(idx, op)] for op in ("keygen", "sign", "verify")}}
        rows.append(row)
        print(f"{impl.scheme:16s} {impl.implementation:28s} "
              f"keygen {row['keygen']['median_us']:9.1f} µs  sign {row['sign']['median_us']:9.1f} µs  "
              f"verify {row['verify']['median_us']:9.1f} µs", flush=True)
    return rows


def sizes() -> dict:
    e, d = Wallet(ECDSA_SECP256K1), Wallet(ED)
    te = e.transfer(d.address, 10, 0)
    td = d.transfer(e.address, 10, 0)
    r, s = ecdsa.decode_raw(SECP256K1, te.signature)
    ders = []
    for _ in range(500):
        w = Wallet(ECDSA_SECP256K1)
        rr, ss = ecdsa.decode_raw(SECP256K1, w.transfer(d.address, 1, 0).signature)
        ders.append(len(ecdsa.encode_der(rr, ss)))
    return {
        ECDSA_SECP256K1: {"secret_key": 32, "public_key_compressed": len(e.public_key),
                          "public_key_uncompressed": len(SECP256K1.encode_point(
                              SECP256K1.decode_point(e.public_key), compressed=False)),
                          "signature_raw": len(te.signature),
                          "signature_der_min": min(ders), "signature_der_max": max(ders),
                          "signature_der_mean": sum(ders) / len(ders),
                          "transaction": te.size()},
        ED: {"secret_key": 32, "public_key": len(d.public_key),
             "signature": len(td.signature), "transaction": td.size()},
    }


def ablation() -> dict:
    
    rng = random.Random(1)
    C, E = SECP256K1, ED25519
    k = rng.randrange(1, C.n)
    k2 = rng.randrange(1, C.n)
    Q = C.mul_base(k2)
    kE = k % E.L
    A = E.mul_base(rng.randrange(1, E.L))
    groups = {
        "secp256k1": {
            "affine (double-and-add)": (lambda: C.mul_affine(k, C.G), 2),
            "jacobien (double-and-add)": (lambda: C.mul(k, C.G), 8),
            "jacobien (échelle de Montgomery)": (lambda: C.mul_ladder(k, C.G), 8),
            "jacobien + table des 2^i·G": (lambda: C.mul_base(k), 8),
            "vérif. : u1·G + u2·Q séparés": (lambda: C.add_affine(C.mul_base(k), C.mul(k2, Q)), 8),
            "vérif. : astuce de Shamir": (lambda: C.mul_add(k, k2, Q), 8),
        },
        "ed25519": {
            "étendu (double-and-add)": (lambda: E.mul(kE, E.B), 8),
            "étendu (échelle de Montgomery)": (lambda: E.mul_ladder(kE, E.B), 8),
            "étendu + table des 2^i·B": (lambda: E.mul_base(kE), 8),
            "vérif. : [S]B et [k]A séparés": (lambda: E.add(E.mul_base(kE), E.mul(kE, A)), 8),
            "vérif. : astuce de Shamir": (lambda: E.mul_add(kE, E.B, kE, A), 8),
        },
        "corps F_p (secp256k1)": {
            "multiplication + réduction": (lambda: k * k2 % C.p, 2000),
            "inverse (Euclide étendu)": (lambda: inv_mod(k, C.p), 200),
            "inverse (Fermat, square-and-multiply)": (lambda: pow_mod(k, C.p - 2, C.p), 40),
        },
    }
    benches = {(g, name): fn for g, rows in groups.items() for name, (fn, _) in rows.items()}
    per_round = {(g, name): n for g, rows in groups.items() for name, (_, n) in rows.items()}
    if QUICK:
        per_round = {key: max(1, n // 4) for key, n in per_round.items()}
    stats = interleaved(benches, per_round, rounds=ROUNDS)
    out = {g: {name: stats[(g, name)] for name in rows} for g, rows in groups.items()}
    for group, rows in out.items():
        for name, t in rows.items():
            print(f"{group:22s} {name:40s} {t['median_us']:10.2f} µs", flush=True)
    return out


if __name__ == "__main__":
    impl = bench_implementations()
    sz = sizes()
    abl = ablation()
    print(save("signatures", {"implementations": impl, "sizes": sz, "ablation": abl}))
