"""Draws docs/architecture.png and docs/flowchart.png (used in the report, Section II)."""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = os.path.dirname(os.path.abspath(__file__))
NAVY, ACC, LIGHT = "#1F3A5F", "#2E6E8E", "#E8F0F7"
CORE, CORE_B = "#D6E6F2", "#1F3A5F"
RED, RED_B = "#FBEAEA", "#B24A4A"
GREEN, GREEN_B = "#EAF5EC", "#3D8B57"
GREY, GREY_B = "#F2F4F7", "#7A8794"


def box(ax, x, y, w, h, text, fc=LIGHT, ec=ACC, bold=False, fs=8):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.25,rounding_size=0.8", fc=fc, ec=ec, lw=1.2))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=NAVY,
            fontweight="bold" if bold else "normal")


def arrow(ax, x1, y1, x2, y2, c=ACC, ls="-"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color=c, lw=1.1, linestyle=ls))


def architecture():
    fig, ax = plt.subplots(figsize=(10, 5.6), dpi=200)
    ax.set_xlim(0, 100); ax.set_ylim(0, 56); ax.axis("off")

    def layer(y, label):
        ax.text(0.5, y, label, fontsize=8, color="#4A5562", fontweight="bold", va="center", rotation=90)

    layer(49, "INTERFACE"); layer(37, "SECURITY"); layer(23.5, "CORE"); layer(9, "LIBRARIES")
    # interface
    box(ax, 4, 46, 22, 6, "cli.py\ncommand line", bold=True)
    box(ax, 30, 46, 22, 6, "gui.py\nPyQt6 desktop app", bold=True)
    box(ax, 56, 46, 18, 6, "demo.py\n8-step demo", bold=True)
    box(ax, 78, 46, 20, 6, "audio.py\nload / save / record", fc=GREY, ec=GREY_B)
    # security
    box(ax, 4, 34, 34, 7, "container.py\n.cwv file: sign → MAC → verify → decrypt", fc=GREEN, ec=GREEN_B, bold=True)
    box(ax, 42, 34, 32, 7, "keys.py\nEd25519 / X25519 identities, HKDF, session", fc=GREEN, ec=GREEN_B, bold=True)
    box(ax, 78, 34, 20, 7, "interceptor.py\nSIGINT attacks", fc=RED, ec=RED_B, bold=True)
    # core
    box(ax, 4, 20, 34, 7.5, "freqcrypt.py\nFFT → hop → permute → phase mask", fc=CORE, ec=CORE_B, bold=True)
    box(ax, 42, 20, 32, 7.5, "keystream.py\nAES-256-CTR → hop, shuffle, phase", fc=CORE, ec=CORE_B, bold=True)
    box(ax, 78, 20, 20, 7.5, "metrics.py · detector.py\nmeasure · anomaly alerts", fc=GREY, ec=GREY_B)
    # libraries
    for i, (t) in enumerate(["cryptography\n(AES, X25519, Ed25519,\nHKDF, HMAC)", "NumPy / SciPy\n(FFT, maths)",
                              "PyQt6 / Matplotlib\n(GUI, plots)", "scikit-learn\n(Isolation Forest)", "soundfile /\nsounddevice"]):
        box(ax, 4 + i * 19, 5, 17, 8, t, fc="white", ec=GREY_B, fs=7.2)

    # arrows interface -> security
    for x_from, x_to in ((15, 15), (41, 30), (65, 36)):
        arrow(ax, x_from, 45.6, x_to, 41.4)            # interfaces use the file format
    arrow(ax, 41, 45.6, 86, 41.4, c=RED_B)              # GUI and demo run the interceptor
    arrow(ax, 65, 45.6, 90, 41.4, c=RED_B)
    # security -> core
    arrow(ax, 21, 33.6, 21, 27.9)
    arrow(ax, 38.4, 37.5, 41.6, 37.5)
    arrow(ax, 58, 33.6, 58, 27.9)
    arrow(ax, 38.4, 23.75, 41.6, 23.75)
    arrow(ax, 88, 33.6, 88, 27.9, c=RED_B)
    # core -> libs
    for x in (12, 31, 50, 69, 88):
        arrow(ax, x, 19.6, x, 13.4, c=GREY_B, ls=":")
    plt.tight_layout()
    plt.savefig(os.path.join(HERE, "architecture.png"), facecolor="white")
    plt.close(fig)


def flowchart():
    fig, ax = plt.subplots(figsize=(10, 7.2), dpi=200)
    ax.set_xlim(0, 100); ax.set_ylim(0, 72); ax.axis("off")

    def diamond(x, y, w, h, text):  # decision shape
        ax.add_patch(plt.Polygon([(x, y + h / 2), (x + w / 2, y + h), (x + w, y + h / 2), (x + w / 2, y)],
                                 fc="#FFF7E6", ec="#C98A2B", lw=1.2))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=7.4, color=NAVY)

    ax.text(4, 69.5, "ENCRYPT  —  container.seal()", fontsize=9, fontweight="bold", color=NAVY)
    ax.text(54, 69.5, "DECRYPT  —  container.open_sealed()", fontsize=9, fontweight="bold", color=NAVY)

    # left: seal
    steps = ["Input: audio, sender (Alice),\nrecipient public key (Bob)",
             "New ephemeral X25519 key,\nrandom salt + nonce",
             "X25519 with Bob's key → shared secret\nHKDF-SHA256 → k_stream, k_mac",
             "freqcrypt.encrypt_samples()\nhop → permute → phase, every frame",
             "Build header; Alice signs it\n(Ed25519)",
             "Append encrypted samples +\nHMAC-SHA256 tag  →  .cwv file"]
    ys = [61, 52, 43, 34, 25, 16]
    for i, (t, y) in enumerate(zip(steps, ys)):
        box(ax, 4, y, 38, 6.4, t, fc=CORE if i == 3 else LIGHT, ec=CORE_B if i == 3 else ACC, bold=(i == 3), fs=7.6)
        if i:
            arrow(ax, 23, ys[i - 1] - 0.4, 23, y + 6.8)

    # right: open
    box(ax, 56, 62, 26, 5, "Input: .cwv file, Bob's keys,\nexpected sender (Alice)", fs=7.4)
    checks = ["Valid header?", "Signature valid?", "Signed by expected\nsender?", "Addressed to me?", "HMAC tag matches?"]
    cy = [53.5, 45, 36.5, 28, 19.5]
    arrow(ax, 69, 61.6, 69, 59.6)
    for i, (t, y) in enumerate(zip(checks, cy)):
        diamond(58.5, y, 21, 6.2, t)
        ax.text(70.5, y - 0.9, "yes", fontsize=6.5, color=GREEN_B)
        if i:
            arrow(ax, 69, cy[i - 1] - 0.1, 69, y + 6.3)
        arrow(ax, 79.6, y + 3.1, 85.6, y + 3.1, c=RED_B)
        ax.text(81.6, y + 3.7, "no", fontsize=6.5, color=RED_B)
    box(ax, 86, 17, 12, 44, "REJECT\n\nnothing is\ndecrypted\n\n(Authentication-\nError or\nIntegrityError)",
        fc=RED, ec=RED_B, bold=True, fs=7.4)
    arrow(ax, 69, 19.4, 69, 15.4)
    box(ax, 56, 9, 26, 6, "freqcrypt.decrypt_samples()\nunmask → unpermute → unhop", fc=CORE, ec=CORE_B, bold=True, fs=7.4)
    arrow(ax, 69, 8.6, 69, 6.4)
    box(ax, 56, 1, 26, 5, "Output: original audio (exact)", fc=GREEN, ec=GREEN_B, bold=True, fs=7.6)

    arrow(ax, 42.4, 19.2, 55.6, 64.5, c=GREY_B, ls="--")
    ax.text(45.5, 44, "file sent over\nany channel", fontsize=7, color="#4A5562", rotation=73)
    plt.tight_layout()
    plt.savefig(os.path.join(HERE, "flowchart.png"), facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    architecture()
    flowchart()
