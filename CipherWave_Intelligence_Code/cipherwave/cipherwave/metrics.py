"""Measurements used in testing and in the security analysis."""
from __future__ import annotations

import numpy as np

from .freqcrypt import FRAME, HI, LO, frame_signal


def _align(a, b):
    m = min(len(a), len(b))
    return np.asarray(a[:m], float), np.asarray(b[:m], float)


def correlation(a, b) -> float:
    a, b = _align(a, b)
    if np.std(a) == 0 or np.std(b) == 0:
        return 0.0
    return float(np.corrcoef(a, b)[0, 1])


def max_abs_error(a, b) -> float:
    a, b = _align(a, b)
    return float(np.max(np.abs(a - b)))


def snr_db(reference, estimate) -> float:
    r, e = _align(reference, estimate)
    noise = np.sum((r - e) ** 2)
    return float("inf") if noise == 0 else float(10 * np.log10(np.sum(r**2) / noise))


def log_spectrogram(x) -> np.ndarray:
    frames, _ = frame_signal(x)
    win = np.hanning(FRAME)
    return np.log10(np.abs(np.fft.rfft(frames * win, axis=1))[:, LO:HI] + 1e-9)


def spectrogram_correlation(a, b) -> float:
    """How similar the spectral SHAPE of two signals is, frame by frame (1 = same, 0 = unrelated).

    Each frame's mean log level and each bin's average are removed first, so loudness,
    silence and the generic tilt of speech do not count. Only frames where the reference has sound are used.
    """
    A, B = log_spectrogram(a), log_spectrogram(b)
    m = min(len(A), len(B))
    A, B = A[:m], B[:m]
    active = frame_energy(a)[:m] > 1e-4 * np.max(frame_energy(a)[:m])
    A = A[active] - A[active].mean(axis=1, keepdims=True)
    B = B[active] - B[active].mean(axis=1, keepdims=True)
    # remove each bin's average too, so a generic "speech-like tilt" earns no credit
    A = A - A.mean(axis=0, keepdims=True)
    B = B - B.mean(axis=0, keepdims=True)
    return correlation(A.ravel(), B.ravel())


def frame_energy(x) -> np.ndarray:
    frames, _ = frame_signal(x)
    return np.sum(frames**2, axis=1)


def spectral_flatness(x) -> float:
    frames, _ = frame_signal(x)
    P = np.abs(np.fft.rfft(frames, axis=1))[:, LO:HI] ** 2 + 1e-12
    keep = P.sum(axis=1) > 1e-6
    P = P[keep] if keep.any() else P
    return float(np.mean(np.exp(np.mean(np.log(P), axis=1)) / np.mean(P, axis=1)))
