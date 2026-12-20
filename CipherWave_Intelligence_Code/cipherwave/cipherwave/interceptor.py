"""SIGINT interceptor: attacks that try to recover a signal without the key.

All attacks work only on encrypted samples (plus, for known-plaintext attacks, one
recording whose content the attacker already knows).
"""
from __future__ import annotations

import numpy as np

from .freqcrypt import FRAME, HI, LO, NBINS, frame_signal


def _bins(x) -> np.ndarray:
    frames, _ = frame_signal(x)
    return np.fft.rfft(frames, axis=1)[:, LO:HI]


def _rebuild(B: np.ndarray, template: np.ndarray, n: int) -> np.ndarray:
    frames, _ = frame_signal(template)
    X = np.fft.rfft(frames, axis=1)
    X[:, LO:HI] = B
    return np.fft.irfft(X, FRAME, axis=1).ravel()[:n]


def speech_profile(clips) -> np.ndarray:
    """Average magnitude per frequency bin over some ordinary speech recordings."""
    return np.mean(np.vstack([np.abs(_bins(c)) for c in clips]), axis=0)


def frequency_analysis_attack(cipher, n: int, profile: np.ndarray) -> np.ndarray:
    """Ciphertext-only. Match the bins' average energy ranking to a typical speech ranking.

    Works against a fixed shuffle (like letter-frequency analysis on a substitution cipher).
    """
    C = _bins(cipher)
    cipher_rank = np.argsort(np.mean(np.abs(C), axis=0))
    speech_rank = np.argsort(profile)
    src = np.empty(NBINS, dtype=int)
    src[cipher_rank] = speech_rank          # encrypted bin -> guessed original bin
    R = np.zeros_like(C)
    R[:, src] = C
    return _rebuild(R, cipher, n)


def known_plaintext_static(known_plain, known_cipher, secret_cipher, n: int) -> np.ndarray:
    """Learn one fixed bin mapping from a known pair, apply it to another recording."""
    A, E = np.abs(_bins(known_plain)), np.abs(_bins(known_cipher))
    m = min(len(A), len(E))
    A, E = A[:m], E[:m]
    A = (A - A.mean(0)) / (A.std(0) + 1e-12)
    E = (E - E.mean(0)) / (E.std(0) + 1e-12)
    src = np.argmax(E.T @ A, axis=1)
    S = _bins(secret_cipher)
    R = np.zeros_like(S)
    R[:, src] = S
    return _rebuild(R, secret_cipher, n)


def known_plaintext_framewise(known_plain, known_cipher, secret_cipher, n: int) -> np.ndarray:
    """Learn a separate mapping and phase mask for every frame index.

    This only helps if two messages used the SAME keystream (nonce reuse).
    Each frame's magnitudes are matched by sorting, and the phase offsets are read off.
    """
    A, E, S = _bins(known_plain), _bins(known_cipher), _bins(secret_cipher)
    m = min(len(A), len(E), len(S))
    R = np.zeros_like(S)
    for f in range(m):
        order_plain = np.argsort(np.abs(A[f]))
        order_cipher = np.argsort(np.abs(E[f]))
        src = np.empty(NBINS, dtype=int)
        src[order_cipher] = order_plain                   # cipher position -> original bin
        phase = np.angle(E[f]) - np.angle(A[f][src])      # mask on each cipher position
        R[f, src] = S[f] * np.exp(-1j * phase)
    return _rebuild(R, secret_cipher, n)
