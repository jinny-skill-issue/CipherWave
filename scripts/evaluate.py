"""Full evaluation. Writes results/results.json and figures to results/.

Usage:  python3 scripts/make_samples.py && python3 scripts/evaluate.py
"""
import glob
import json
import os
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cipherwave import audio, container, interceptor as ic, metrics as m  # noqa: E402
from cipherwave.container import HEADER_LEN, IntegrityError  # noqa: E402
from cipherwave.detector import SignalDetector, inject  # noqa: E402
from cipherwave.freqcrypt import MODE_FULL, MODE_WEAK, decrypt_samples, encrypt_samples  # noqa: E402
from cipherwave.keys import AuthenticationError, Identity  # noqa: E402

OUT = ROOT / "results"
OUT.mkdir(exist_ok=True)
SR = 16000
rng = np.random.default_rng(2026)


def stats(v):
    v = np.asarray(v, float)
    return {"mean": float(v.mean()), "std": float(v.std()), "min": float(v.min()), "max": float(v.max()), "n": int(len(v))}


def main():
    files = sorted(glob.glob(str(ROOT / "samples" / "speech_*.wav")))
    if not files:
        sys.exit("no samples: run scripts/make_samples.py first")
    clips = [audio.load(f)[0] for f in files]
    R = {"clips": len(clips), "total_seconds": float(sum(len(c) for c in clips) / SR)}
    alice, bob, eve = Identity.generate("Alice"), Identity.generate("Bob"), Identity.generate("Eve")

    # ---------- 1. correctness and key behaviour ----------
    err_raw, err_file, c_wave, c_spec, c_wrong, c_bit, c_nonce = [], [], [], [], [], [], []
    for x in clips:
        k, n0 = os.urandom(32), os.urandom(16)
        y, n = encrypt_samples(x, k, n0)
        err_raw.append(m.max_abs_error(x, decrypt_samples(y, n, k, n0)))
        c_wave.append(m.correlation(x, y)); c_spec.append(m.spectrogram_correlation(x, y))
        c_wrong.append(m.spectrogram_correlation(x, decrypt_samples(y, n, os.urandom(32), n0)))
        kb = bytearray(k); kb[rng.integers(32)] ^= 1 << int(rng.integers(8))
        c_bit.append(m.spectrogram_correlation(x, decrypt_samples(y, n, bytes(kb), n0)))
        y2, _ = encrypt_samples(x, k, os.urandom(16))
        c_nonce.append(m.correlation(y, y2))
        blob = container.seal(x, SR, alice, bob.public)
        err_file.append(m.max_abs_error(x, container.open_sealed(blob, bob, alice.public)[0]))
    R["correctness"] = {"max_err_raw": stats(err_raw), "max_err_file": stats(err_file),
                        "corr_wave_cipher": stats(np.abs(c_wave)), "spec_cipher": stats(np.abs(c_spec)),
                        "spec_wrong_key": stats(np.abs(c_wrong)), "spec_one_bit": stats(np.abs(c_bit)),
                        "corr_two_encryptions": stats(np.abs(c_nonce))}

    # ---------- 2. tamper and identity checks ----------
    blob = container.seal(clips[0], SR, alice, bob.public)
    rejected = {"header": 0, "payload": 0, "tag": 0}
    trials = {"header": 0, "payload": 0, "tag": 0}
    for _ in range(300):
        b = bytearray(blob)
        region = rng.choice(["header", "payload", "tag"])
        lo, hi = {"header": (0, HEADER_LEN), "payload": (HEADER_LEN, len(b) - 32), "tag": (len(b) - 32, len(b))}[region]
        b[int(rng.integers(lo, hi))] ^= 1 << int(rng.integers(8))
        trials[region] += 1
        try:
            container.open_sealed(bytes(b), bob, alice.public)
        except (IntegrityError, AuthenticationError, ValueError):
            rejected[region] += 1
    wrong_recipient = impersonation = False
    try:
        container.open_sealed(blob, eve)
    except AuthenticationError:
        wrong_recipient = True
    try:
        container.open_sealed(container.seal(clips[0], SR, eve, bob.public), bob, alice.public)
    except AuthenticationError:
        impersonation = True
    R["tamper"] = {"trials": trials, "rejected": rejected, "wrong_recipient_rejected": wrong_recipient,
                   "impersonation_rejected": impersonation}

    # ---------- 3. SIGINT attacks ----------
    schemes = [("weak", MODE_WEAK, True), ("full", MODE_FULL, False), ("full_nonce_reuse", MODE_FULL, True)]
    attacks = ["frequency_analysis", "known_plaintext", "per_frame_known_plaintext"]
    A = {s[0]: {a: [] for a in attacks} for s in schemes}
    ref_noise = []
    pairs = [(i, (i + 1) % len(clips)) for i in range(len(clips))]
    examples = {}
    for i, j in pairs:
        known, secret = clips[i], clips[j]
        profile = ic.speech_profile([c for t, c in enumerate(clips) if t not in (i, j)])
        noisy = secret + np.std(secret) * 0.1 * rng.standard_normal(len(secret))   # 20 dB SNR copy
        ref_noise.append(m.spectrogram_correlation(secret, noisy))
        for name, mode, reuse in schemes:
            k, na = os.urandom(32), os.urandom(16)
            nb = na if reuse else os.urandom(16)
            ky, _ = encrypt_samples(known, k, na, mode)
            sy, n = encrypt_samples(secret, k, nb, mode)
            rec = {"frequency_analysis": ic.frequency_analysis_attack(sy, n, profile),
                   "known_plaintext": ic.known_plaintext_static(known, ky, sy, n),
                   "per_frame_known_plaintext": ic.known_plaintext_framewise(known, ky, sy, n)}
            for a in attacks:
                A[name][a].append(m.spectrogram_correlation(secret, rec[a]))
            if i == 0:
                best = max(attacks, key=lambda a: A[name][a][-1])
                examples[name] = (rec[best], best)
                examples["secret"] = secret
    R["attacks"] = {s: {a: stats(v) for a, v in d.items()} for s, d in A.items()}
    R["attacks"]["reference_20db_noisy_copy"] = stats(ref_noise)

    # ---------- 4. leakage ----------
    e_corr, flat_o, flat_e = [], [], []
    for x in clips:
        y, _ = encrypt_samples(x, os.urandom(32), os.urandom(16))
        e1, e2 = m.frame_energy(x), m.frame_energy(y)
        e_corr.append(m.correlation(e1, e2[:len(e1)]))
        flat_o.append(m.spectral_flatness(x)); flat_e.append(m.spectral_flatness(y[:len(x)]))
    R["leakage"] = {"frame_energy_corr": stats(e_corr), "flatness_orig": stats(flat_o), "flatness_enc": stats(flat_e)}

    # ---------- 5. channel noise robustness ----------
    noise = {}
    for snr in [60, 40, 30, 20, 10]:
        out_snr, out_spec = [], []
        for x in clips:
            k, n0 = os.urandom(32), os.urandom(16)
            y, n = encrypt_samples(x, k, n0)
            yn = y + np.std(y) * 10 ** (-snr / 20) * rng.standard_normal(len(y))
            d = decrypt_samples(yn, n, k, n0)
            out_snr.append(m.snr_db(x, d)); out_spec.append(m.spectrogram_correlation(x, d))
        noise[str(snr)] = {"decrypted_snr_db": stats(out_snr), "spec": stats(out_spec)}
    q_snr = []
    for x in clips:
        k, n0 = os.urandom(32), os.urandom(16)
        y, n = encrypt_samples(x, k, n0)
        peak = np.max(np.abs(y))
        yq = np.round(y / peak * 32767) / 32767 * peak
        q_snr.append(m.snr_db(x, decrypt_samples(yq, n, k, n0)))
    R["noise"] = noise
    R["int16_quantization_snr_db"] = stats(q_snr)

    # ---------- 6. detector (leave-one-out) ----------
    fa, det = [], {"tone": [], "burst": [], "sweep": []}
    for i, x in enumerate(clips):
        d = SignalDetector().fit([c for t, c in enumerate(clips) if t != i], SR)
        fa.append(d.flag(x, SR).mean())
        for kind in det:
            det[kind].append(d.flag(inject(x, SR, kind, 1.0, 1.0, seed=i), SR)[4:8].mean())
    R["detector"] = {"false_alarm_rate": stats(fa), **{f"detect_{k}": stats(v) for k, v in det.items()}}

    # ---------- 7. speed ----------
    x = np.concatenate(clips)
    k, n0 = os.urandom(32), os.urandom(16)
    t0 = time.perf_counter(); y, n = encrypt_samples(x, k, n0); t1 = time.perf_counter()
    decrypt_samples(y, n, k, n0); t2 = time.perf_counter()
    secs = len(x) / SR
    R["speed"] = {"audio_seconds": secs, "encrypt_s": t1 - t0, "decrypt_s": t2 - t1,
                  "encrypt_x_realtime": secs / (t1 - t0), "decrypt_x_realtime": secs / (t2 - t1)}

    (OUT / "results.json").write_text(json.dumps(R, indent=2))
    figures(clips[2], examples, R)
    print(json.dumps(R, indent=2))


def figures(x, examples, R):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    def spec(ax, sig, title):
        sig = np.asarray(sig, float) + 1e-6 * np.random.default_rng(0).standard_normal(len(sig))
        ax.specgram(sig, NFFT=512, Fs=SR, noverlap=384, cmap="magma", vmin=-110, vmax=-10)
        ax.set_title(title, fontsize=10, color="#1F3A5F", fontweight="bold")
        ax.set_xlabel("Time (s)", fontsize=8); ax.tick_params(labelsize=7)

    k, n0 = os.urandom(32), os.urandom(16)
    y, n = encrypt_samples(x, k, n0)
    fig, axs = plt.subplots(1, 4, figsize=(12, 3.0), dpi=180, sharey=True)
    for ax, s, t in zip(axs, [x, y[:n], decrypt_samples(y, n, os.urandom(32), n0), decrypt_samples(y, n, k, n0)],
                        ["(a) Original speech", "(b) Encrypted", "(c) Wrong key", "(d) Right key"]):
        spec(ax, s, t)
    axs[0].set_ylabel("Frequency (Hz)", fontsize=8)
    plt.tight_layout(); plt.savefig(OUT / "fig_speech.png", facecolor="white"); plt.close()

    fig, axs = plt.subplots(1, 4, figsize=(12, 3.0), dpi=180, sharey=True)
    items = [(examples["secret"], "(a) Secret recording")]
    for key, label in [("weak", "(b) Attack on weak scrambler"), ("full", "(c) Attack on CipherWave"),
                       ("full_nonce_reuse", "(d) CipherWave, nonce reused")]:
        items.append((examples[key][0], label))
    for ax, (s, t) in zip(axs, items):
        spec(ax, s, t)
    axs[0].set_ylabel("Frequency (Hz)", fontsize=8)
    plt.tight_layout(); plt.savefig(OUT / "fig_attacks.png", facecolor="white"); plt.close()

    # attack bar chart
    A = R["attacks"]
    labels = ["Frequency\nanalysis", "Known-\nplaintext", "Per-frame\nknown-plaintext"]
    keys = ["frequency_analysis", "known_plaintext", "per_frame_known_plaintext"]
    fig, ax = plt.subplots(figsize=(8, 3.4), dpi=180)
    w = 0.26
    for i, (s, name, col) in enumerate([("weak", "Weak scrambler", "#B24A4A"), ("full", "CipherWave", "#2E6E8E"),
                                         ("full_nonce_reuse", "CipherWave, nonce reused", "#C98A2B")]):
        vals = [A[s][k]["mean"] for k in keys]
        errs = [A[s][k]["std"] for k in keys]
        ax.bar(np.arange(3) + (i - 1) * w, vals, w, yerr=errs, label=name, color=col, capsize=3)
    ax.axhline(A["reference_20db_noisy_copy"]["mean"], ls="--", color="#555", lw=1)
    ax.text(2.45, A["reference_20db_noisy_copy"]["mean"] + 0.02, "clean speech + 20 dB noise", fontsize=7, ha="right", color="#555")
    ax.set_xticks(np.arange(3)); ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylabel("Similarity to secret\n(1 = fully recovered)", fontsize=8); ax.set_ylim(-0.1, 1.1)
    ax.legend(fontsize=7, loc="upper left"); ax.tick_params(labelsize=7)
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout(); plt.savefig(OUT / "fig_attack_bars.png", facecolor="white"); plt.close()

    # noise chart
    N = R["noise"]
    snrs = [int(s) for s in N]
    fig, ax = plt.subplots(figsize=(6, 3.0), dpi=180)
    ax.plot(snrs, [N[str(s)]["spec"]["mean"] for s in snrs], "o-", color="#2E6E8E")
    ax.set_xlabel("Channel SNR (dB)", fontsize=8); ax.set_ylabel("Similarity after decryption", fontsize=8)
    ax.invert_xaxis(); ax.set_ylim(0, 1.05); ax.grid(alpha=0.3); ax.tick_params(labelsize=7)
    ax.spines[["top", "right"]].set_visible(False)
    plt.tight_layout(); plt.savefig(OUT / "fig_noise.png", facecolor="white"); plt.close()


if __name__ == "__main__":
    main()
