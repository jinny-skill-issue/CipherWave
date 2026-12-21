"""Audio input and output. Recording and playback need the optional `sounddevice` package."""
from __future__ import annotations

from math import gcd
from pathlib import Path

import numpy as np

DEFAULT_SR = 16000


def load(path: str | Path, target_sr: int = DEFAULT_SR) -> tuple[np.ndarray, int]:
    import soundfile as sf
    from scipy.signal import resample_poly

    x, sr = sf.read(str(path), dtype="float64", always_2d=True)
    x = x.mean(axis=1)
    if target_sr and sr != target_sr:
        g = gcd(sr, target_sr)
        x = resample_poly(x, target_sr // g, sr // g)
        sr = target_sr
    return x, sr


def save(path: str | Path, x: np.ndarray, sr: int, normalize: bool = False) -> None:
    """Save as 16-bit WAV. normalize=True scales to full range (used for listening copies)."""
    import soundfile as sf

    x = np.asarray(x, dtype=np.float64)
    peak = float(np.max(np.abs(x))) if len(x) else 0.0
    if normalize and peak > 0:
        x = 0.95 * x / peak
    elif peak > 1.0:
        x = x / peak
    sf.write(str(path), x, sr, subtype="PCM_16")


def record(seconds: float, sr: int = DEFAULT_SR) -> np.ndarray:
    import sounddevice as sd

    x = sd.rec(int(seconds * sr), samplerate=sr, channels=1, dtype="float64")
    sd.wait()
    return x[:, 0]


def play(x: np.ndarray, sr: int) -> None:
    import sounddevice as sd

    x = np.asarray(x, dtype=np.float64)
    peak = float(np.max(np.abs(x))) or 1.0
    sd.play(0.9 * x / peak, sr)
    sd.wait()
