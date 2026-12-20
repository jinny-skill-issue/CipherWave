"""PyQt6 desktop demo: record or load audio, encrypt, decrypt, tamper, and attack."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import numpy as np
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (QApplication, QCheckBox, QFileDialog, QGridLayout, QHBoxLayout, QLabel,
                             QMainWindow, QPushButton, QTextEdit, QVBoxLayout, QWidget)
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure

from . import audio, container, interceptor, metrics
from .container import IntegrityError
from .freqcrypt import MODE_FULL, MODE_WEAK, decrypt_samples, encrypt_samples
from .keys import AuthenticationError, Identity

DEMO_DIR = Path(os.environ.get("CIPHERWAVE_HOME", Path.home() / ".cipherwave")) / "demo"
ROOT = Path(__file__).resolve().parents[1]

try:
    import sounddevice  # noqa: F401
    HAVE_SOUND = True
except Exception:  # missing library or no audio device
    HAVE_SOUND = False


def demo_identity(name: str) -> Identity:
    folder = DEMO_DIR / name.lower()
    if not (folder / "sign.key").exists():
        Identity.generate(name).save(folder)
    return Identity.load(folder)


def fallback_signal(sr=16000, dur=4.0, seed=0):
    rng = np.random.default_rng(seed)
    t = np.arange(int(sr * dur)) / sr
    f0 = 130 + 50 * np.sin(2 * np.pi * (0.6 + 0.3 * seed) * t)
    ph = 2 * np.pi * np.cumsum(f0) / sr
    v = sum((1 / k) * np.sin(k * ph) for k in range(1, 12))
    env = (np.sin(2 * np.pi * 1.4 * t + seed) > -0.3).astype(float)
    x = v * env + 0.01 * rng.standard_normal(len(t))
    return x / np.max(np.abs(x))


class Spectro(FigureCanvasQTAgg):
    def __init__(self, title):
        self.fig = Figure(figsize=(4, 2.4), dpi=100, tight_layout=True)
        super().__init__(self.fig)
        self.ax = self.fig.add_subplot(111)
        self.title = title
        self.clear()

    def clear(self):
        self.ax.clear()
        self.ax.set_title(self.title, fontsize=10, fontweight="bold", color="#1F3A5F")
        self.ax.set_xticks([]); self.ax.set_yticks([])
        self.ax.text(0.5, 0.5, "—", ha="center", va="center", color="#999", transform=self.ax.transAxes)
        self.draw_idle()

    def show(self, x, sr, subtitle=""):
        self.ax.clear()
        x = np.asarray(x, float) + 1e-6 * np.random.default_rng(0).standard_normal(len(x))
        self.ax.specgram(x, NFFT=512, Fs=sr, noverlap=384, cmap="magma", vmin=-110, vmax=-10)
        self.ax.set_title(self.title + (f"\n{subtitle}" if subtitle else ""), fontsize=9.5, fontweight="bold", color="#1F3A5F")
        self.ax.set_xlabel("Time (s)", fontsize=8); self.ax.set_ylabel("Hz", fontsize=8)
        self.ax.tick_params(labelsize=7)
        self.draw_idle()


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CipherWave Intelligence — Frequency Encryption Demo")
        self.resize(1180, 820)
        self.alice, self.bob, self.eve = demo_identity("Alice"), demo_identity("Bob"), demo_identity("Eve")
        self.x = self.sr = self.blob = self.dec = None

        central = QWidget(); self.setCentralWidget(central)
        root = QVBoxLayout(central)
        hdr = QLabel(f"<b>Sender:</b> Alice &nbsp; <b>Receiver:</b> Bob ({self.bob.public.fingerprint}) &nbsp; "
                     f"<b>Eavesdropper:</b> Eve")
        root.addWidget(hdr)

        def row(*specs):
            h = QHBoxLayout()
            for text, fn, enabled in specs:
                b = QPushButton(text); b.clicked.connect(fn); b.setEnabled(enabled); b.setMinimumHeight(34)
                h.addWidget(b)
            root.addLayout(h)
            return h

        row(("📂 Load WAV", self.load, True), ("🎤 Record 4 s", self.record, HAVE_SOUND),
            ("🔊 Play original", lambda: self.play(self.x), HAVE_SOUND),
            ("▶ Play encrypted", lambda: self.play(container.ciphertext_samples(self.blob) if self.blob else None), HAVE_SOUND),
            ("▶ Play decrypted", lambda: self.play(self.dec), HAVE_SOUND))
        row(("🔒 Encrypt (Alice → Bob)", self.encrypt, True), ("🔓 Decrypt as Bob", self.decrypt_bob, True),
            ("🚫 Decrypt with wrong key", self.decrypt_wrong, True), ("✂ Tamper 1 sample", self.tamper, True),
            ("🕵 Run interceptor", self.attack, True))
        self.weak = QCheckBox("Weak scrambler mode (fixed pattern, for comparison)")
        root.addWidget(self.weak)

        grid = QGridLayout()
        self.p_orig, self.p_enc = Spectro("Original"), Spectro("Encrypted (what Eve records)")
        self.p_dec, self.p_att = Spectro("Decrypted"), Spectro("Interceptor's best recovery")
        for i, p in enumerate((self.p_orig, self.p_enc, self.p_dec, self.p_att)):
            grid.addWidget(p, i // 2, i % 2)
        root.addLayout(grid, stretch=1)

        self.log = QTextEdit(readOnly=True); self.log.setMaximumHeight(150)
        root.addWidget(self.log)
        self.say("Ready. Load or record a signal, then press Encrypt.", "#1F3A5F")
        if not HAVE_SOUND:
            self.say("Audio device library not found: recording and playback are disabled (pip install sounddevice).", "#B26B00")

    # ---------------- helpers ----------------
    def say(self, msg, color="#222"):
        self.log.append(f'<span style="color:{color}">{msg}</span>')

    def need(self, what):
        if what is None:
            self.say("Do the previous step first.", "#B26B00")
            return True
        return False

    def set_signal(self, x, sr, label):
        self.x, self.sr, self.blob, self.dec = x, sr, None, None
        for p in (self.p_enc, self.p_dec, self.p_att):
            p.clear()
        self.p_orig.show(x, sr, label)
        self.say(f"Loaded {label}: {len(x) / sr:.1f} s at {sr} Hz.")

    def play(self, x):
        if x is not None and HAVE_SOUND:
            audio.play(x, self.sr)

    # ---------------- actions ----------------
    def load(self, _=False, path=None):
        if path is None:
            path, _f = QFileDialog.getOpenFileName(self, "Open WAV", str(ROOT / "samples"), "Audio (*.wav *.flac *.ogg)")
            if not path:
                return
        x, sr = audio.load(path)
        self.set_signal(x, sr, Path(path).name)

    def record(self):
        self.say("Recording 4 seconds…", "#1F3A5F"); QApplication.processEvents()
        self.set_signal(audio.record(4.0), audio.DEFAULT_SR, "microphone")

    def encrypt(self):
        if self.need(self.x):
            return
        mode = MODE_WEAK if self.weak.isChecked() else MODE_FULL
        self.blob = container.seal(self.x, self.sr, self.alice, self.bob.public, mode)
        y = container.ciphertext_samples(self.blob)
        c = metrics.spectrogram_correlation(self.x, y)
        self.p_enc.show(y, self.sr, f"similarity to original: {c:+.2f}")
        self.say(f"🔒 Encrypted in <b>{mode}</b> mode: {len(self.blob):,} bytes, fresh nonce, signed by Alice, HMAC added.", "#1F3A5F")

    def decrypt_bob(self):
        if self.need(self.blob):
            return
        try:
            self.dec, _, _ = container.open_sealed(self.blob, self.bob, self.alice.public)
        except (AuthenticationError, IntegrityError) as e:
            self.p_dec.clear(); self.say(f"✗ Rejected: {e}", "#B24A4A"); return
        err = metrics.max_abs_error(self.x, self.dec)
        self.p_dec.show(self.dec, self.sr, f"max error {err:.1e}")
        self.say(f"✓ Signature ✓ Recipient ✓ HMAC ✓ — decrypted exactly (max error {err:.1e}).", "#2E7D32")

    def decrypt_wrong(self):
        if self.need(self.blob):
            return
        try:
            container.open_sealed(self.blob, self.eve)
        except (AuthenticationError, IntegrityError) as e:
            self.say(f"✗ Eve's key rejected by the file: {e}", "#B24A4A")
        h = container.parse_header(self.blob)
        y = container.ciphertext_samples(self.blob)
        wrong = decrypt_samples(y, h.n_samples, os.urandom(32), h.nonce, h.mode)
        self.dec = wrong
        self.p_dec.show(wrong, self.sr, f"wrong key → similarity {metrics.spectrogram_correlation(self.x, wrong):+.2f}")
        self.say("Forcing decryption with a random wrong key still gives noise.", "#B24A4A")

    def tamper(self):
        if self.need(self.blob):
            return
        b = bytearray(self.blob)
        b[container.HEADER_LEN + 4000] ^= 0x01
        try:
            container.open_sealed(bytes(b), self.bob, self.alice.public)
            self.say("Tampered file was accepted (this should never happen).", "#B24A4A")
        except (AuthenticationError, IntegrityError) as e:
            self.p_dec.clear()
            self.say(f"✂ Flipped one bit in the encrypted samples → ✗ {e}", "#B24A4A")

    def attack(self):
        if self.need(self.x):
            return
        known_path = ROOT / "samples" / "speech_00.wav"
        known = audio.load(known_path)[0] if known_path.exists() else fallback_signal(seed=3)
        mode = MODE_WEAK if self.weak.isChecked() else MODE_FULL
        key = os.urandom(32)
        ky, _ = encrypt_samples(known, key, os.urandom(16) if mode == MODE_FULL else bytes(16), mode)
        sy, n = encrypt_samples(self.x, key, os.urandom(16) if mode == MODE_FULL else bytes(16), mode)
        tries = {
            "known-plaintext": interceptor.known_plaintext_static(known, ky, sy, n),
            "per-frame known-plaintext": interceptor.known_plaintext_framewise(known, ky, sy, n),
            "frequency analysis": interceptor.frequency_analysis_attack(sy, n, interceptor.speech_profile([known])),
        }
        scores = {k: metrics.spectrogram_correlation(self.x, v) for k, v in tries.items()}
        best = max(scores, key=scores.get)
        self.p_att.show(tries[best], self.sr, f"{best}: similarity {scores[best]:+.2f}")
        verdict = "BROKEN" if scores[best] > 0.5 else "failed"
        color = "#B24A4A" if verdict == "BROKEN" else "#2E7D32"
        self.say(f"🕵 Interceptor vs <b>{mode}</b> mode: " + ", ".join(f"{k} {v:+.2f}" for k, v in scores.items())
                 + f" → attack <b>{verdict}</b>.", color)


def main(screenshot: str | None = None):
    app = QApplication.instance() or QApplication(sys.argv)
    w = Window()
    w.show()
    if screenshot or "--screenshot" in sys.argv:
        out = screenshot or sys.argv[sys.argv.index("--screenshot") + 1]

        def run():
            sample = ROOT / "samples" / "speech_02.wav"
            if sample.exists():
                w.load(path=str(sample))
            else:
                w.set_signal(fallback_signal(), 16000, "test signal")
            if os.environ.get('CW_SHOT_WEAK'):
                w.weak.setChecked(True)
            w.encrypt(); w.tamper(); w.decrypt_bob(); w.attack()
            QApplication.processEvents()
            QTimer.singleShot(300, lambda: (w.grab().save(out), app.quit()))
        QTimer.singleShot(200, run)
    return app.exec()


if __name__ == "__main__":
    main()
