"""Frequency-domain encryption: the heart of CipherWave.

For every 32 ms frame:

    encrypt:  FFT -> hop -> permute -> phase mask -> inverse FFT
    decrypt:  FFT -> remove phase mask -> un-permute -> un-hop -> inverse FFT

Each layer is a tiny function with an exact inverse, so decryption just runs the
inverses in reverse order. The keystream (keystream.py) decides the hop, the shuffle
and the phases, and gives the same values to the sender and the receiver.

Frames do not overlap, so irfft followed by rfft returns the same bins and
decryption is exact (up to floating-point rounding).
"""
from __future__ import annotations

import numpy as np

from .keystream import FrameParams, Keystream, next_frame_params

FRAME = 512                     # samples per frame (32 ms at 16 kHz)
LO, HI = 1, FRAME // 2          # encrypted bins: 1 .. 255 (0 Hz and Nyquist stay as they are)
NBINS = HI - LO                 # 255 bins, each 31.25 Hz wide at 16 kHz

MODE_FULL = "full"              # CipherWave: new hop / shuffle / phase every frame
MODE_WEAK = "weak"              # old-style scrambler: one hop / shuffle for everything, no phase


# ---------------- the three layers and their inverses ----------------
def hop(bins: np.ndarray, offset: int) -> np.ndarray:
    """Layer 1: rotate the whole band by `offset` bins (frequency hopping)."""
    return np.roll(bins, offset)


def unhop(bins: np.ndarray, offset: int) -> np.ndarray:
    return np.roll(bins, -offset)


def permute(bins: np.ndarray, perm: np.ndarray) -> np.ndarray:
    """Layer 2: output position i takes input bin perm[i] (band permutation)."""
    return bins[perm]


def unpermute(bins: np.ndarray, perm: np.ndarray) -> np.ndarray:
    out = np.empty_like(bins)
    out[perm] = bins                       # put every bin back where it came from
    return out


def mask_phase(bins: np.ndarray, phase: np.ndarray) -> np.ndarray:
    """Layer 3: rotate each bin's phase by a secret angle (size is unchanged)."""
    return bins * np.exp(1j * phase)


def unmask_phase(bins: np.ndarray, phase: np.ndarray) -> np.ndarray:
    return bins * np.exp(-1j * phase)


# ---------------- one frame ----------------
def encrypt_frame(frame: np.ndarray, p: FrameParams, use_phase: bool = True) -> np.ndarray:
    X = np.fft.rfft(frame)                 # 512 samples -> 257 frequency bins
    B = X[LO:HI]                           # the 255 bins we encrypt
    B = hop(B, p.hop)
    B = permute(B, p.perm)
    if use_phase:
        B = mask_phase(B, p.phase)
    X[LO:HI] = B
    return np.fft.irfft(X, FRAME)          # back to 512 samples


def decrypt_frame(frame: np.ndarray, p: FrameParams, use_phase: bool = True) -> np.ndarray:
    X = np.fft.rfft(frame)
    B = X[LO:HI]
    if use_phase:
        B = unmask_phase(B, p.phase)
    B = unpermute(B, p.perm)
    B = unhop(B, p.hop)
    X[LO:HI] = B
    return np.fft.irfft(X, FRAME)


# ---------------- whole signal ----------------
def frame_signal(x: np.ndarray) -> tuple[np.ndarray, int]:
    """Cut a signal into 512-sample frames (zero-padding the last one)."""
    x = np.asarray(x, dtype=np.float64).ravel()
    n = len(x)
    pad = (-n) % FRAME
    return np.concatenate([x, np.zeros(pad)]).reshape(-1, FRAME), n


def frame_params(ks: Keystream, mode: str, nframes: int):
    """Yield the secret parameters for each frame, in order."""
    if mode == MODE_FULL:
        for _ in range(nframes):
            yield next_frame_params(ks, NBINS)          # fresh every frame
    elif mode == MODE_WEAK:
        fixed = next_frame_params(ks, NBINS)            # drawn once, reused forever
        for _ in range(nframes):
            yield fixed
    else:
        raise ValueError(f"unknown mode {mode!r}")


def encrypt_samples(x: np.ndarray, key: bytes, nonce: bytes, mode: str = MODE_FULL) -> tuple[np.ndarray, int]:
    """Return (encrypted samples padded to whole frames, original length)."""
    frames, n = frame_signal(x)
    ks = Keystream(key, nonce)
    use_phase = mode == MODE_FULL
    out = [encrypt_frame(f, p, use_phase) for f, p in zip(frames, frame_params(ks, mode, len(frames)))]
    return np.concatenate(out), n


def decrypt_samples(y: np.ndarray, n: int, key: bytes, nonce: bytes, mode: str = MODE_FULL) -> np.ndarray:
    """Exact inverse of encrypt_samples (same key, nonce and mode)."""
    y = np.asarray(y, dtype=np.float64).ravel()
    if len(y) % FRAME:
        raise ValueError("encrypted length must be a whole number of frames")
    frames = y.reshape(-1, FRAME)
    ks = Keystream(key, nonce)
    use_phase = mode == MODE_FULL
    out = [decrypt_frame(f, p, use_phase) for f, p in zip(frames, frame_params(ks, mode, len(frames)))]
    return np.concatenate(out)[:n]
