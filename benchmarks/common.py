from __future__ import annotations

import gc
import json
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "benchmarks" / "results"
sys.path.insert(0, str(ROOT))


def environment() -> dict:
    cpu = "inconnu"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        cpu = platform.processor() or "inconnu"
    info = {"python": platform.python_version(), "implementation": platform.python_implementation(),
            "os": platform.platform(), "cpu": cpu}
    for mod in ("cryptography", "coincurve", "nacl", "ecdsa"):
        try:
            info[mod] = __import__(mod).__version__
        except Exception:
            pass
    try:
        from cryptography.hazmat.backends.openssl import backend
        info["openssl"] = backend.openssl_version_text()
    except Exception:
        pass
    return info


def time_op(fn, n: int, warmup: int = 3) -> dict:
   
    for _ in range(warmup):
        fn()
    samples = []
    gc.disable()
    try:
        for _ in range(n):
            t0 = time.perf_counter_ns()
            fn()
            samples.append((time.perf_counter_ns() - t0) / 1000)
    finally:
        gc.enable()
    q = statistics.quantiles(samples, n=4)
    return {"median_us": statistics.median(samples), "q1_us": q[0], "q3_us": q[2],
            "mean_us": statistics.fmean(samples), "n": n}


def interleaved(benches: dict, n_per_round: dict | int, rounds: int = 10,
                warmup: int = 2) -> dict:
   
    samples = {name: [] for name in benches}
    for fn in benches.values():
        for _ in range(warmup):
            fn()
    gc.disable()
    try:
        for _ in range(rounds):
            for name, fn in benches.items():
                n = n_per_round if isinstance(n_per_round, int) else n_per_round[name]
                for _ in range(n):
                    t0 = time.perf_counter_ns()
                    fn()
                    samples[name].append((time.perf_counter_ns() - t0) / 1000)
    finally:
        gc.enable()
    out = {}
    for name, xs in samples.items():
        q = statistics.quantiles(xs, n=4)
        out[name] = {"median_us": statistics.median(xs), "q1_us": q[0], "q3_us": q[2],
                     "mean_us": statistics.fmean(xs), "n": len(xs)}
    return out


def save(name: str, payload: dict) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{name}.json"
    payload = {"environment": environment(), **payload}
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False))
    return path
