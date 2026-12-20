"""Frequency-domain encryption: keyed hop + permutation + phase mask, frame by frame.

Frames do not overlap, so irfft followed by rfft returns the same bins and
decryption is exact (up to floating-point rounding).
"""
from __future__ import annotations

import numpy as np

from .keystream import FrameParams, Keystream, next_frame_params

FRAME = 512                     # samples per frame (32 ms at 16 kHz)
LO, HI = 1, FRAME // 2          # encrypted bins: 1 .. FRAME/2 - 1 (DC and Nyquist stay real)
NBINS = HI - LO                 # 255

MODE_FULL = "full"              # new hop/shuffle/phase every frame (CipherWave)
MODE_WEAK = "weak"              # one hop/shuffle for the whole signal, no phase (old scrambler)


def frame_signal(x: np.ndarray) -> tuple[np.ndarray, int]:
    x = np.asarray(x, dtype=np.float64).ravel()
    n = len(x)
    pad = (-n) % FRAME
    return np.concatenate([x, np.zeros(pad)]).reshape(-1, FRAME), n


def _params(ks: Keystream, mode: str, nframes: int):
    if mode == MODE_FULL:
        for _ in range(nframes):
            yield next_frame_params(ks, NBINS)
    elif mode == MODE_WEAK:
        p = next_frame_params(ks, NBINS)
        fixed = FrameParams(p.hop, p.perm, np.zeros(NBINS))
        for _ in range(nframes):
            yield fixed
    else:
        raise ValueError(f"unknown mode {mode!r}")


def encrypt_samples(x: np.ndarray, key: bytes, nonce: bytes, mode: str = MODE_FULL) -> tuple[np.ndarray, int]:
    """Return (encrypted samples padded to whole frames, original length)."""
    frames, n = frame_signal(x)
    out = np.empty_like(frames)
    ks = Keystream(key, nonce)
    for f, p in enumerate(_params(ks, mode, len(frames))):
        X = np.fft.rfft(frames[f])
        B = np.roll(X[LO:HI], p.hop)          # layer 1: frequency hopping
        B = B[p.perm]                         # layer 2: band permutation
        if mode == MODE_FULL:
            B = B * np.exp(1j * p.phase)      # layer 3: phase masking
        X[LO:HI] = B
        out[f] = np.fft.irfft(X, FRAME)
    return out.ravel(), n


def decrypt_samples(y: np.ndarray, n: int, key: bytes, nonce: bytes, mode: str = MODE_FULL) -> np.ndarray:
    y = np.asarray(y, dtype=np.float64).ravel()
    if len(y) % FRAME:
        raise ValueError("encrypted length must be a whole number of frames")
    frames = y.reshape(-1, FRAME)
    out = np.empty_like(frames)
    ks = Keystream(key, nonce)
    for f, p in enumerate(_params(ks, mode, len(frames))):
        X = np.fft.rfft(frames[f])
        B = X[LO:HI]
        if mode == MODE_FULL:
            B = B * np.exp(-1j * p.phase)
        U = np.empty_like(B)
        U[p.perm] = B
        X[LO:HI] = np.roll(U, -p.hop)
        out[f] = np.fft.irfft(X, FRAME)
    return out.ravel()[:n]
