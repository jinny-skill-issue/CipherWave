"""AES-256-CTR keystream turned into per-frame scrambling parameters."""
from __future__ import annotations

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class Keystream:
    """Reads AES-256-CTR output in order. Same key + nonce -> same bytes, same order."""

    def __init__(self, key: bytes, nonce: bytes):
        if len(key) != 32:
            raise ValueError("keystream key must be 32 bytes (AES-256)")
        if len(nonce) != 16:
            raise ValueError("nonce must be 16 bytes")
        self._enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()

    def read_u64(self, count: int) -> np.ndarray:
        return np.frombuffer(self._enc.update(bytes(8 * count)), dtype="<u8")


def fisher_yates(draws: np.ndarray, n: int) -> np.ndarray:
    """Keyed Fisher-Yates shuffle of range(n).

    draws[i] is a 64-bit keystream value used for position i (i = n-1 .. 1).
    Taking it modulo (i + 1) has a bias below 2**-55 for n < 2**9, which is negligible.
    """
    perm = np.arange(n)
    for i in range(n - 1, 0, -1):
        j = int(draws[i] % (i + 1))
        perm[i], perm[j] = perm[j], perm[i]
    return perm


class FrameParams:
    """Hop offset, permutation and phase mask for one frame."""

    __slots__ = ("hop", "perm", "phase")

    def __init__(self, hop: int, perm: np.ndarray, phase: np.ndarray):
        self.hop, self.perm, self.phase = hop, perm, phase


def next_frame_params(ks: Keystream, nbins: int) -> FrameParams:
    r = ks.read_u64(1 + 2 * nbins)
    hop = int(r[0] % nbins)
    perm = fisher_yates(r[1:1 + nbins], nbins)
    phase = (r[1 + nbins:].astype(np.float64) / 2.0**64) * (2.0 * np.pi)
    return FrameParams(hop, perm, phase)
