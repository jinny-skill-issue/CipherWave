import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

NAVY = "#1F3A5F"; ACC = "#2E6E8E"; LIGHT = "#E8F0F7"; KEY = "#EAF5EC"; KEYB = "#3D8B57"; RED = "#FBEAEA"; REDB = "#B24A4A"

fig, ax = plt.subplots(figsize=(10, 4.2), dpi=200)
ax.set_xlim(0, 100); ax.set_ylim(0, 41); ax.axis("off")

def box(x, y, w, h, t, fc=LIGHT, ec=ACC, bold=False, fs=8):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1.0", fc=fc, ec=ec, lw=1.2))
    ax.text(x + w / 2, y + h / 2, t, ha="center", va="center", fontsize=fs, color=NAVY, fontweight="bold" if bold else "normal")

def arrow(x1, y1, x2, y2, c=ACC, ls="-"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color=c, lw=1.2, linestyle=ls))

# key row
box(30, 19.5, 32, 6, "Key setup: X25519 → HKDF\n→ AES-256-CTR keystream (+ HMAC key)", fc=KEY, ec=KEYB, bold=True, fs=7.6)

# sender row (y=30)
ax.text(1, 38.5, "SENDER  (encrypt)", fontsize=8.5, fontweight="bold", color=NAVY)
xs = [1, 15, 29, 43, 57, 71, 85]
labels = ["Input\nsignal", "Frames\n+ FFT", "1. Hop\n(keyed shift)", "2. Permute\n(keyed shuffle)", "3. Phase\nmask", "IFFT", "Encrypted\nsignal + HMAC"]
for i, (x, l) in enumerate(zip(xs, labels)):
    box(x, 30, 12.5, 6.5, l, bold=(i in (2, 3, 4)), fc="#D6E6F2" if i in (2, 3, 4) else LIGHT)
    if i: arrow(xs[i - 1] + 12.9, 33.25, x - 0.4, 33.25)

# receiver row (y=8)
ax.text(1, 16.5, "RECEIVER  (decrypt)", fontsize=8.5, fontweight="bold", color=NAVY)
labels_r = ["Original\nsignal", "IFFT", "Undo hop", "Undo\npermute", "Remove\nphase mask", "FFT", "Check HMAC\nfirst"]
for i, (x, l) in enumerate(zip(xs, labels_r)):
    box(x, 8, 12.5, 6.5, l, bold=(i in (2, 3, 4)), fc="#D6E6F2" if i in (2, 3, 4) else LIGHT)
    if i: arrow(x - 0.4 + 0.0, 11.25, xs[i - 1] + 12.9, 11.25) if False else arrow(x - 0.4, 11.25, xs[i - 1] + 12.9, 11.25)

# channel down the right side
arrow(91.25, 29.6, 91.25, 15.0)
ax.text(93.5, 22.5, "channel /\nfile", fontsize=7.5, color="#4A5562", va="center")

# keystream feeds
for x in (35.25, 49.25, 63.25):
    arrow(min(max(x, 32), 60), 25.9, x, 29.6, c=KEYB, ls="--")
    arrow(min(max(x, 32), 60), 19.1, x, 14.9, c=KEYB, ls="--")

# interceptor
box(66, 19.5, 20, 6, "SIGINT interceptor\nrecords signal → sees noise", fc=RED, ec=REDB, fs=7.5)
arrow(86.4, 22.5, 90.8, 22.5, c=REDB)

ax.text(1, 2.5, "Same key  →  same keystream  →  the receiver runs every step in reverse.  Wrong key  →  noise.",
        fontsize=7.8, color="#4A5562")
plt.tight_layout()
plt.savefig(__import__("os").path.join(__import__("os").path.dirname(__file__), "pipeline.png"), facecolor="white")
