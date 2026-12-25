from __future__ import annotations

import math
import random
import statistics
import sys
import time

from common import save

from ecchain.crypto.ecdlp import bsgs, pollard_rho, toy_curve

QUICK = "--quick" in sys.argv
BSGS_BITS = range(16, 33 if QUICK else 37, 4)
RHO_BITS = range(16, 37 if QUICK else 45, 4)


def trials_for(bits: int) -> int:
    return 6 if bits <= 32 else (3 if bits <= 40 else 2)


def run() -> dict:
    rows = []
    for algo, bits_range, fn in (("BSGS", BSGS_BITS, bsgs), ("rho de Pollard", RHO_BITS, pollard_rho)):
        for bits in bits_range:
            C = toy_curve(bits)
            rng = random.Random(bits)
            ops, secs = [], []
            for t in range(trials_for(bits)):
                k = rng.randrange(1, C.n)
                Q = C.mul(k, C.G)
                t0 = time.perf_counter()
                found, nops = fn(C, C.G, Q, C.n) if algo == "BSGS" else fn(C, C.G, Q, C.n, seed=t)
                secs.append(time.perf_counter() - t0)
                assert found == k
                ops.append(nops)
            row = {"algorithm": algo, "bits": bits, "order": C.n, "trials": len(ops),
                   "ops_mean": statistics.fmean(ops), "seconds_mean": statistics.fmean(secs),
                   "ops_over_sqrt_n": statistics.fmean(ops) / math.isqrt(C.n)}
            rows.append(row)
            print(f"{algo:15s} {bits:2d} bits  {row['ops_mean']:12.0f} op.  "
                  f"{row['seconds_mean']:8.3f} s  op/√n = {row['ops_over_sqrt_n']:.2f}", flush=True)
    # Ajustement log2(temps) = a·bits + b sur rho, puis extrapolation
    rho = [r for r in rows if r["algorithm"] == "rho de Pollard"]
    xs = [r["bits"] for r in rho]
    ys = [math.log2(r["seconds_mean"]) for r in rho]
    fit = statistics.linear_regression(xs, ys)
    us_per_op = statistics.fmean(r["seconds_mean"] / r["ops_mean"] for r in rho) * 1e6
    sec_256 = 2 ** (fit.slope * 256 + fit.intercept)
    return {"rows": rows, "rho_fit_slope": fit.slope, "rho_fit_intercept": fit.intercept,
            "us_per_group_op": us_per_op, "extrapolated_seconds_256": sec_256,
            "extrapolated_years_256": sec_256 / (365.25 * 86400)}

if __name__ == "__main__":
    res = run()
    print(f"pente log2(temps)/bit = {res['rho_fit_slope']:.3f} (théorie : 0,5)")
    print(f"extrapolation 256 bits : {res['extrapolated_years_256']:.2e} ans")
    print(save("ecdlp", res))
