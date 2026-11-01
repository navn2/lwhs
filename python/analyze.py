#!/usr/bin/env python3
"""
analyze.py - turn results/*.csv into the numbers and plots for the report.

  python3 analyze.py                 reads results/ours.csv, tls_psk.csv, tls_cert.csv
  python3 analyze.py --flash plain=758240 ours=764384 tls_psk=817536 tls_cert=817536

Flash sizes: the size of build/client_<mode>/lwhs_node.bin in bytes
(`ls -l` on Linux/macOS, `dir` on Windows). The "plain" build is the baseline,
so the report shows what each security mode ADDS on top of Wi-Fi + TCP.

Outputs:
  results/summary.md     the comparison table for the report
  results/fig_time.png   handshake time (median, with p95 whisker)
  results/fig_bytes.png  bytes on the wire
  results/fig_heap.png   peak heap
  results/fig_flash.png  flash added (only if --flash is given)
Needs: pip install pandas matplotlib
"""
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

MODES = ["ours", "tls_psk", "tls_cert"]
LABEL = {"ours": "Ours", "tls_psk": "TLS-PSK", "tls_cert": "TLS-Cert"}
# Round trips the CLIENT waits for during the handshake (it stops timing after its last send):
# ours: CH -> SH (1); TLS 1.2 full handshake: Hello -> ServerHelloDone, Finished -> Finished (2)
RTTS = {"ours": 1, "tls_psk": 2, "tls_cert": 2}
WARMUP = 5

frames = []
for m in MODES:
    path = f"results/{m}.csv"
    if not os.path.exists(path):
        print(f"missing {path} - skipping")
        continue
    d = pd.read_csv(path)
    d = d[d["run"] >= WARMUP]                       # drop warm-up runs
    bad = (d["ok"] != 1).sum()
    if bad:
        print(f"WARNING: {bad} failed handshakes in {m} - investigate before reporting")
    d = d[d["ok"] == 1]
    d["bytes"] = d["tx_bytes"] + d["rx_bytes"]
    frames.append(d)
df = pd.concat(frames)

flash = {}
if "--flash" in sys.argv:
    for kv in sys.argv[sys.argv.index("--flash") + 1:]:
        k, v = kv.split("=")
        flash[k] = int(v)

rows = []
for m in [x for x in MODES if x in set(df["mode"])]:
    d = df[df["mode"] == m]
    q = lambda col, p: d[col].quantile(p)  # noqa: E731
    rows.append({
        "Mode": LABEL[m],
        "Runs": len(d),
        "Handshake ms (median)": q("hs_us", .5) / 1000,
        "Handshake ms (p95)": q("hs_us", .95) / 1000,
        "Crypto ms (median)": q("crypto_us", .5) / 1000 if m == "ours" else float("nan"),
        "RTT ms (median)": q("rtt_us", .5) / 1000,
        "Client RTT waits": RTTS[m],
        "Est. compute ms": (q("hs_us", .5) - RTTS[m] * q("rtt_us", .5)) / 1000,
        "Bytes on wire": int(q("bytes", .5)),
        "Peak heap KB": q("heap_bytes", .5) / 1024,
        "Flash added KB": (flash[m] - flash["plain"]) / 1024 if m in flash and "plain" in flash
                          else float("nan"),
    })
summary = pd.DataFrame(rows)
os.makedirs("results", exist_ok=True)
with open("results/summary.md", "w") as f:          # markdown table, no extra packages
    fmt = lambda v: f"{v:.2f}" if isinstance(v, float) else str(v)  # noqa: E731
    f.write("| " + " | ".join(summary.columns) + " |\n")
    f.write("|" + "---|" * len(summary.columns) + "\n")
    for _, r in summary.iterrows():
        f.write("| " + " | ".join(fmt(v) for v in r) + " |\n")
print(summary.to_string(index=False, float_format=lambda x: f"{x:.2f}"))


def bar(col, scale, ylabel, fname, whisker=True):
    labels, med, lo, hi = [], [], [], []
    for m in [x for x in MODES if x in set(df["mode"])]:
        v = df[df["mode"] == m][col] / scale
        labels.append(LABEL[m])
        med.append(v.median())
        lo.append(v.median() - v.quantile(.05))
        hi.append(v.quantile(.95) - v.median())
    fig, ax = plt.subplots(figsize=(5, 3.2), dpi=200)
    ax.bar(labels, med, color=["#2563eb", "#9ca3af", "#6b7280"][:len(labels)],
           yerr=[lo, hi] if whisker else None, capsize=4)
    for i, v in enumerate(med):           # label sits above the whisker, never on it
        top = v + (hi[i] if whisker else 0)
        ax.text(i, top * 1.02, f"{v:.1f}", ha="center", va="bottom", fontsize=8)
    ax.set_ylabel(ylabel)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(f"results/{fname}")
    plt.close(fig)


bar("hs_us", 1000, "Handshake time (ms)\nmedian, whiskers p5-p95", "fig_time.png")
bar("bytes", 1, "Bytes on the wire\n(both directions)", "fig_bytes.png", whisker=False)
bar("heap_bytes", 1024, "Peak extra heap (KB)", "fig_heap.png", whisker=False)
if flash and "plain" in flash:
    ms = [m for m in MODES if m in flash]
    fig, ax = plt.subplots(figsize=(5, 3.2), dpi=200)
    vals = [(flash[m] - flash["plain"]) / 1024 for m in ms]
    ax.bar([LABEL[m] for m in ms], vals, color=["#2563eb", "#9ca3af", "#6b7280"][:len(ms)])
    for i, v in enumerate(vals):
        ax.text(i, v, f"{v:.1f}", ha="center", va="bottom", fontsize=8)
    ax.set_ylabel("Flash added over plain TCP (KB)")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig("results/fig_flash.png")
print("wrote results/summary.md and results/fig_*.png")
