import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = Path(__file__).resolve().parent / "results"
OUT = Path(__file__).resolve().parent.parent / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)
BLUE, GREY = "#2563eb", "#9ca3af"
plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})

sig = json.loads((R / "signatures.json").read_text())
rows = sig["implementations"]
fig, ax = plt.subplots(figsize=(8, 4.2))
labels = [f"{r['scheme'].split('-')[0].upper() if 'ecdsa' in r['scheme'] else 'Ed25519'} · {r['implementation']}" for r in rows]
y = range(len(rows))
for op, marker, fill in (("keygen", "s", False), ("sign", "o", False), ("verify", "o", True)):
    for i, r in zip(y, rows):
        c = BLUE if "scratch" in r["implementation"] else GREY
        ax.scatter(r[op]["median_us"], i, marker=marker, s=40, facecolors=c if fill else "none", edgecolors=c,
                   label=op if i == 0 else None)
ax.set_xscale("log"); ax.set_yticks(list(y)); ax.set_yticklabels(labels); ax.invert_yaxis()
ax.set_xlabel("temps médian (µs, échelle log)")
ax.set_title("Génération (carré), signature (rond vide), vérification (rond plein)", fontsize=10)
fig.tight_layout(); fig.savefig(OUT / "signatures.png", dpi=150); plt.close(fig)

att = json.loads((R / "attacks.json").read_text())["timing"]["rows"]
fig, ax = plt.subplots(figsize=(7, 3.8))
ax.plot([r["weight"] for r in att], [r["double_and_add_ms"] for r in att], "o-", color=BLUE, label="double-and-add")
ax.plot([r["weight"] for r in att], [r["ladder_ms"] for r in att], "o-", color=GREY, label="échelle de Montgomery")
ax.set_xlabel("poids de Hamming du scalaire (bits à 1 sur 256)"); ax.set_ylabel("temps (ms)"); ax.set_ylim(0, 3)
ax.legend(frameon=False); ax.set_title("Fuite temporelle de k·G (secp256k1)", fontsize=10)
fig.tight_layout(); fig.savefig(OUT / "timing.png", dpi=150); plt.close(fig)

ec = json.loads((R / "ecdlp.json").read_text())["rows"]
fig, ax = plt.subplots(figsize=(7, 3.8))
for algo, c in (("rho de Pollard", BLUE), ("BSGS", GREY)):
    pts = [r for r in ec if r["algorithm"] == algo]
    ax.plot([r["bits"] for r in pts], [r["ops_mean"] for r in pts], "o-", color=c, label=algo)
bits = [16, 44]
ax.plot(bits, [2 ** (b / 2) for b in bits], "--", color="#6b7280", label="√n")
ax.set_yscale("log", base=2); ax.set_xlabel("taille de l'ordre n (bits)"); ax.set_ylabel("opérations de groupe")
ax.legend(frameon=False); ax.set_title("Coût du logarithme discret", fontsize=10)
fig.tight_layout(); fig.savefig(OUT / "ecdlp.png", dpi=150); plt.close(fig)
print("figures écrites dans", OUT)
