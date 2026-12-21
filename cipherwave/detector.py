"""Optional weird-signal detector: Isolation Forest over simple spectral features."""
from __future__ import annotations

import numpy as np

FEATURES = ["dominant_hz", "rms_db", "flatness", "centroid_hz", "hf_ratio", "hf_db", "peak_db"]


def window_features(x: np.ndarray, sr: int, win_s: float = 0.25) -> np.ndarray:
    w = int(win_s * sr)
    rows = []
    for s in range(0, len(x) - w + 1, w):
        seg = x[s:s + w] * np.hanning(w)
        P = np.abs(np.fft.rfft(seg)) ** 2 + 1e-12
        f = np.fft.rfftfreq(w, 1 / sr)
        rms = np.sqrt(np.mean(x[s:s + w] ** 2)) + 1e-9
        rows.append([
            f[np.argmax(P[1:]) + 1],
            20 * np.log10(rms),
            np.exp(np.mean(np.log(P))) / np.mean(P),
            np.sum(f * P) / np.sum(P),
            np.sum(P[f > 4000]) / np.sum(P),
            10 * np.log10(np.sum(P[f > 4000]) / w),          # absolute energy above 4 kHz
            10 * np.log10(np.max(P[1:]) / np.median(P[1:])),  # how peaky (carriers are very peaky)
        ])
    return np.array(rows)


class SignalDetector:
    """Learns what normal signals look like, then flags 0.25 s windows that do not fit.

    Near-silent windows (below -50 dB) are skipped: digital silence gives extreme
    feature values that would distort the model, and silence is not a threat.
    The alarm threshold is the 2nd percentile of anomaly scores on the training data.
    """

    SILENCE_DB = -50.0

    def __init__(self, threshold_pct: float = 2.0, seed: int = 0):
        from sklearn.ensemble import IsolationForest
        from sklearn.preprocessing import StandardScaler

        self.scaler = StandardScaler()
        self.model = IsolationForest(n_estimators=300, random_state=seed)
        self.threshold_pct = threshold_pct
        self.threshold = None

    def fit(self, normal_clips, sr: int) -> "SignalDetector":
        F = np.vstack([window_features(c, sr) for c in normal_clips])
        F = F[F[:, 1] > self.SILENCE_DB]
        Z = self.scaler.fit_transform(F)
        self.model.fit(Z)
        self.threshold = np.percentile(self.model.score_samples(Z), self.threshold_pct)
        return self

    def scores(self, x: np.ndarray, sr: int) -> np.ndarray:
        return self.model.score_samples(self.scaler.transform(window_features(x, sr)))

    def flag(self, x: np.ndarray, sr: int) -> np.ndarray:
        """True for every 0.25 s window that looks abnormal."""
        F = window_features(x, sr)
        active = F[:, 1] > self.SILENCE_DB
        return (self.model.score_samples(self.scaler.transform(F)) < self.threshold) & active


def inject(x: np.ndarray, sr: int, kind: str, start_s: float, dur_s: float, seed: int = 0) -> np.ndarray:
    """Add a test anomaly: 'tone' (steady carrier), 'burst' (wideband noise) or 'sweep' (jammer chirp)."""
    rng = np.random.default_rng(seed)
    y = x.copy()
    a, b = int(start_s * sr), int((start_s + dur_s) * sr)
    t = np.arange(b - a) / sr
    if kind == "tone":
        y[a:b] += 0.3 * np.sin(2 * np.pi * 6200 * t)
    elif kind == "burst":
        y[a:b] += 0.3 * rng.standard_normal(b - a)
    elif kind == "sweep":
        y[a:b] += 0.3 * np.sin(2 * np.pi * (4500 * t + 3000 * t**2 / max(dur_s, 1e-9)))
    else:
        raise ValueError(kind)
    return y
