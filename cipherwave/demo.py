"""Step-by-step terminal demo for the presentation.

    python3 -m cipherwave demo                 # press Enter between steps
    python3 -m cipherwave demo --no-pause      # run straight through

Everything it makes goes into demo_out/ (WAV files you can play + one spectrogram figure).
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

import numpy as np

from . import audio, container, interceptor, metrics
from .container import IntegrityError
from .freqcrypt import MODE_FULL, MODE_WEAK, decrypt_samples, encrypt_samples
from .keys import AuthenticationError, Identity

ROOT = Path(__file__).resolve().parents[1]
G, R, B, Y, DIM, END = "\033[32m", "\033[31m", "\033[1;34m", "\033[33m", "\033[2m", "\033[0m"


def _speech_or_tone(name: str):
    p = ROOT / "samples" / name
    if p.exists():
        return audio.load(p)
    sr = 16000                                   # fallback if samples/ was not generated
    t = np.arange(int(3.5 * sr)) / sr
    ph = 2 * np.pi * np.cumsum(140 + 50 * np.sin(2 * np.pi * 0.7 * t)) / sr
    x = sum(np.sin(k * ph) / k for k in range(1, 12)) * (np.sin(2 * np.pi * 1.3 * t) > -0.3)
    return x / np.max(np.abs(x)), sr


class Demo:
    def __init__(self, pause: bool, out: Path):
        self.pause, self.out, self.n = pause, out, 0
        out.mkdir(exist_ok=True)

    def step(self, title: str):
        self.n += 1
        if self.pause and self.n > 1:
            input(f"{DIM}  [Enter] next step{END}")
        print(f"\n{B}STEP {self.n}. {title}{END}")

    def save(self, name, x, sr, normalize=True):
        audio.save(self.out / name, x, sr, normalize=normalize)
        return f"{DIM}{self.out / name}{END}"


def run(pause: bool = True, sample: str = "speech_02.wav", out: str = "demo_out"):
    d = Demo(pause, Path(out))
    x, sr = _speech_or_tone(sample)

    d.step("The secret recording")
    print(f"  {len(x) / sr:.1f} s of audio at {sr} Hz -> {d.save('1_original.wav', x, sr)}")
    print("  Frequencies 0-8,000 Hz, split into 255 bins of 31.25 Hz per 32 ms frame.")

    d.step("Create identities (Ed25519 for signing + X25519 for receiving)")
    alice, bob, eve = (Identity.generate(n) for n in ("Alice", "Bob", "Eve"))
    for who in (alice, bob, eve):
        print(f"  {who.name:5s} fingerprint: {who.public.fingerprint}")

    d.step("Alice encrypts the frequencies for Bob")
    blob = container.seal(x, sr, alice, bob.public)
    y = container.ciphertext_samples(blob)
    print("  fresh ephemeral X25519 key -> HKDF -> AES-256-CTR keystream -> hop + shuffle + phase mask")
    print(f"  file size: {len(blob):,} bytes (signed by Alice, HMAC-SHA256 tag at the end)")
    print(f"  similarity to the original: {metrics.spectrogram_correlation(x, y):+.3f}   (1 = same, 0 = unrelated)")
    print(f"  what an eavesdropper records -> {d.save('2_encrypted.wav', y, sr)}")

    d.step("Eve tries to open the file")
    try:
        container.open_sealed(blob, eve)
    except (AuthenticationError, IntegrityError) as e:
        print(f"  {R}✗ rejected: {e}{END}")
    h = container.parse_header(blob)
    wrong = decrypt_samples(y, h.n_samples, os.urandom(32), h.nonce)
    print(f"  forcing decryption with a random wrong key -> similarity {metrics.spectrogram_correlation(x, wrong):+.3f}")
    print(f"  -> {d.save('3_wrong_key.wav', wrong, sr)}")

    d.step("Bob decrypts")
    dec, _, _ = container.open_sealed(blob, bob, expected_sender=alice.public)
    print(f"  {G}✓ signature  ✓ sender is Alice  ✓ addressed to Bob  ✓ HMAC{END}")
    print(f"  max error vs original: {metrics.max_abs_error(x, dec):.1e}  (exact)")
    print(f"  -> {d.save('4_decrypted.wav', dec, sr, normalize=False)}")

    d.step("Someone flips ONE bit in the file")
    tampered = bytearray(blob)
    tampered[container.HEADER_LEN + 5000] ^= 1
    try:
        container.open_sealed(bytes(tampered), bob, alice.public)
        print(f"  {R}tampered file accepted (should never happen){END}")
    except (AuthenticationError, IntegrityError) as e:
        print(f"  {R}✗ rejected before decryption: {e}{END}")

    d.step("SIGINT interceptor: attack with one known recording")
    known, _ = _speech_or_tone("speech_00.wav")
    profile_clips = [audio.load(p)[0] for p in sorted((ROOT / "samples").glob("speech_0[4-9].wav"))] or [known]
    key = os.urandom(32)
    n1, n2 = os.urandom(16), os.urandom(16)
    print(f"  {'scheme':30s} {'freq-analysis':>13s} {'known-plain':>12s} {'per-frame':>10s}")
    recovered = {}
    for label, mode, na, nb in [("weak scrambler (fixed)", MODE_WEAK, n1, n1),
                                ("CipherWave (fresh nonce)", MODE_FULL, n1, n2),
                                ("CipherWave, NONCE REUSED", MODE_FULL, n1, n1)]:
        ky, _ = encrypt_samples(known, key, na, mode)
        sy, n = encrypt_samples(x, key, nb, mode)
        tries = [interceptor.frequency_analysis_attack(sy, n, interceptor.speech_profile(profile_clips)),
                 interceptor.known_plaintext_static(known, ky, sy, n),
                 interceptor.known_plaintext_framewise(known, ky, sy, n)]
        s = [metrics.spectrogram_correlation(x, t) for t in tries]
        best = int(np.argmax(s))
        recovered[label] = tries[best]
        colour = R if s[best] > 0.5 else G
        print(f"  {label:30s} {s[0]:13.2f} {s[1]:12.2f} {s[2]:10.2f}  {colour}{'BROKEN' if s[best] > 0.5 else 'safe'}{END}")
    print(f"  attacker's recovery of the weak scrambler -> {d.save('5_attack_weak.wav', recovered['weak scrambler (fixed)'], sr)}")
    print(f"  attacker's recovery of CipherWave        -> {d.save('6_attack_cipherwave.wav', recovered['CipherWave (fresh nonce)'], sr)}")

    d.step("Summary figure")
    _figure(d.out / "demo.png", sr, [(x, "Original"), (y, "Encrypted"), (wrong, "Wrong key"), (dec, "Decrypted"),
                                     (recovered["weak scrambler (fixed)"], "Attack: weak"),
                                     (recovered["CipherWave (fresh nonce)"], "Attack: CipherWave")])
    print(f"  {DIM}{d.out / 'demo.png'}{END}")
    print(f"\n{G}Done. Play the WAV files in {d.out}/ in order.{END}")


def _figure(path, sr, items):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axs = plt.subplots(2, 3, figsize=(12, 5.5), dpi=150, sharey=True)
    for ax, (sig, title) in zip(axs.ravel(), items):
        sig = np.asarray(sig, float) + 1e-6 * np.random.default_rng(0).standard_normal(len(sig))
        ax.specgram(sig, NFFT=512, Fs=sr, noverlap=384, cmap="magma", vmin=-110, vmax=-10)
        ax.set_title(title, fontsize=10, fontweight="bold", color="#1F3A5F")
        ax.tick_params(labelsize=7)
    plt.tight_layout()
    plt.savefig(path, facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory():
        run()
