#!/usr/bin/env python3
"""
plot_desktop.py - Review 2 figures from the desktop prototype benchmark.

  cd tests && make bench MBEDTLS=~/mbedtls      (writes results/desktop/*.csv)
  python3 python/plot_desktop.py                (run from the repo root)

Reads results/desktop/{ours,tls_psk,tls_cert}.csv and the ESP32 firmware sizes
below, writes results/desktop/fig_*.png and results/desktop/summary.md.
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

D = "results/desktop"
MODES = ["ours", "tls_psk", "tls_cert"]
LABEL = {"ours": "Proposed", "tls_psk": "TLS 1.2 PSK", "tls_cert": "TLS 1.2 Cert"}
COL = {"ours": "#1d4ed8", "tls_psk": "#9ca3af", "tls_cert": "#4b5563"}
WARMUP = 5

# ESP32 firmware sizes (bytes of build/client_<mode>/lwhs_node.bin, ESP-IDF v5.5.1)
FLASH = {"plain": 758256, "ours": 764416, "tls_psk": 817568, "tls_cert": 817568}

plt.rcParams.update({"font.size": 12, "font.family": "DejaVu Sans",
                     "axes.spines.top": False, "axes.spines.right": False})

df = {}
for m in MODES:
    d = pd.read_csv(f"{D}/{m}.csv")
    d = d[d["run"] % 205 >= WARMUP]
    assert (d["ok"] == 1).all() and (d["echo_ok"] == 1).all(), f"failed runs in {m}"
    d["bytes"] = d["tx_bytes"] + d["rx_bytes"]
    df[m] = d


def bars(values, ylabel, title, fname, errs=None, fmt="{:.1f}", note=None):
    fig, ax = plt.subplots(figsize=(6.4, 4.2), dpi=200)
    xs = [LABEL[m] for m in values]
    vs = list(values.values())
    ax.bar(xs, vs, color=[COL[m] for m in values], width=0.6,
           yerr=errs, capsize=5 if errs else 0, ecolor="#111827")
    top = [v + (errs[1][i] if errs else 0) for i, v in enumerate(vs)]
    for i, v in enumerate(vs):
        ax.text(i, top[i] + max(vs) * 0.02, fmt.format(v), ha="center", va="bottom",
                fontsize=12, fontweight="bold")
    ax.set_ylabel(ylabel)
    ax.set_title(title, fontsize=13, fontweight="bold", loc="left")
    ax.set_ylim(0, max(top) * 1.18)
    if note:
        fig.text(0.01, 0.01, note, fontsize=8.5, color="#6b7280")
    fig.tight_layout(rect=(0, 0.07 if note else 0, 1, 1))
    fig.savefig(f"{D}/{fname}")
    plt.close(fig)


NOTE = "Desktop prototype: x86-64, loopback TCP, mbedTLS 3.6.2\n400 handshakes per mode; bar = median, whiskers = p5 to p95"
med = {m: df[m]["hs_us"].median() / 1000 for m in MODES}
lo = [med[m] - df[m]["hs_us"].quantile(.05) / 1000 for m in MODES]
hi = [df[m]["hs_us"].quantile(.95) / 1000 - med[m] for m in MODES]
bars(med, "Handshake time (ms)", "Handshake time", "fig_time.png", errs=[lo, hi],
     fmt="{:.2f}", note=NOTE)

bars({m: df[m]["bytes"].median() for m in MODES}, "Bytes on the wire (both directions)",
     "Handshake size", "fig_bytes.png", fmt="{:.0f} B",
     note="Application-layer bytes for one full handshake, identical on every run")

bars({m: df[m]["heap_bytes"].median() / 1024 for m in MODES}, "Peak heap during handshake (KB)",
     "Client heap usage", "fig_heap.png", fmt="{:.1f} KB",
     note="Measured by wrapping calloc/free on the desktop prototype (mbedTLS default buffer sizes)")

bars({m: (FLASH[m] - FLASH["plain"]) / 1024 for m in MODES}, "Flash added over plain TCP (KB)",
     "ESP32 firmware size overhead", "fig_flash.png", fmt="{:.1f} KB",
     note="ESP-IDF v5.5.1 builds of the same app; plain TCP echo build = 758,256 B")

rows = []
for m in MODES:
    d = df[m]
    rows.append([LABEL[m], len(d), f"{d['hs_us'].median()/1000:.2f}",
                 f"{d['hs_us'].quantile(.95)/1000:.2f}",
                 f"{d['crypto_us'].median()/1000:.2f}" if m == "ours" else "-",
                 f"{d['bytes'].median():.0f}", f"{d['heap_bytes'].median()/1024:.1f}",
                 f"{(FLASH[m]-FLASH['plain'])/1024:.1f}"])
hdr = ["Mode", "Runs", "Handshake ms (median)", "Handshake ms (p95)", "Client crypto ms",
       "Bytes", "Peak heap KB", "Flash added KB"]
with open(f"{D}/summary.md", "w") as f:
    f.write("| " + " | ".join(hdr) + " |\n|" + "---|" * len(hdr) + "\n")
    for r in rows:
        f.write("| " + " | ".join(map(str, r)) + " |\n")
print(open(f"{D}/summary.md").read())
