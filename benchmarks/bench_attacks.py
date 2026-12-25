from __future__ import annotations

import sys

from common import save

from ecchain.attacks import biased_nonce, timing

QUICK = "--quick" in sys.argv

GRID = [(128, [2, 3, 4]), (64, [4, 5, 6]), (32, [8, 9, 10, 11]), (16, [16, 17, 18])]
if QUICK:
    GRID = [(128, [2, 3]), (64, [4, 5])]


def lattice() -> list[dict]:
    rows = []
    for bias, ms in GRID:
        for m in ms:
            trials = 3 if bias == 16 else 10
            r = biased_nonce.run_experiment(bias, m, trials=trials)
            rows.append(r)
            print(f"biais {bias:3d} bits, {m:2d} signatures : {r['success']}/{trials} "
                  f"en {r['seconds_avg']:.2f} s", flush=True)
    return rows


def timing_leak() -> dict:
    rows = timing.experiment(weights=range(16, 256, 16), per_weight=8 if QUICK else 20,
                             repeats=3 if QUICK else 6)
    for r in rows:
        print(f"poids {r['weight']:3d} : double-and-add {r['double_and_add_ms']:.3f} ms, "
              f"échelle {r['ladder_ms']:.3f} ms", flush=True)
    return {"rows": rows,
            "slope_double_and_add_us_per_bit": 1000 * timing.slope(rows, "double_and_add_ms"),
            "slope_ladder_us_per_bit": 1000 * timing.slope(rows, "ladder_ms")}


if __name__ == "__main__":
    if "--timing-only" in sys.argv:
        import json
        from common import RESULTS
        previous = json.loads((RESULTS / "attacks.json").read_text())
        t = timing_leak()
        print(save("attacks", {"timing": t, "lattice": previous["lattice"]}))
    else:
        t = timing_leak()
        lat = lattice()
        print(save("attacks", {"timing": t, "lattice": lat}))
