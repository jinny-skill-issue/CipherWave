import os

import numpy as np
import pytest

from cipherwave import metrics
from cipherwave.freqcrypt import FRAME, MODE_FULL, MODE_WEAK, decrypt_samples, encrypt_samples
from cipherwave.keystream import Keystream, fisher_yates, next_frame_params


@pytest.mark.parametrize("mode", [MODE_FULL, MODE_WEAK])
def test_exact_roundtrip(signal, mode):
    k, n0 = os.urandom(32), os.urandom(16)
    y, n = encrypt_samples(signal, k, n0, mode)
    assert len(y) % FRAME == 0 and n == len(signal)
    assert metrics.max_abs_error(signal, decrypt_samples(y, n, k, n0, mode)) < 1e-12


@pytest.mark.parametrize("length", [1, FRAME - 1, FRAME, FRAME + 1, 3 * FRAME + 77])
def test_any_length(length):
    x = np.random.default_rng(length).standard_normal(length)
    k, n0 = os.urandom(32), os.urandom(16)
    y, n = encrypt_samples(x, k, n0)
    assert np.allclose(decrypt_samples(y, n, k, n0), x, atol=1e-12)


def test_ciphertext_unrelated(signal):
    y, _ = encrypt_samples(signal, os.urandom(32), os.urandom(16))
    assert abs(metrics.correlation(signal, y)) < 0.05
    assert abs(metrics.spectrogram_correlation(signal, y)) < 0.05


def test_wrong_key_gives_noise(signal):
    k, n0 = os.urandom(32), os.urandom(16)
    y, n = encrypt_samples(signal, k, n0)
    out = decrypt_samples(y, n, os.urandom(32), n0)
    assert abs(metrics.spectrogram_correlation(signal, out)) < 0.05


def test_one_bit_key_change(signal):
    k, n0 = os.urandom(32), os.urandom(16)
    y, n = encrypt_samples(signal, k, n0)
    k2 = bytearray(k); k2[-1] ^= 1
    assert abs(metrics.spectrogram_correlation(signal, decrypt_samples(y, n, bytes(k2), n0))) < 0.05


def test_fresh_nonce_changes_everything(signal):
    k = os.urandom(32)
    a, _ = encrypt_samples(signal, k, os.urandom(16))
    b, _ = encrypt_samples(signal, k, os.urandom(16))
    assert abs(metrics.correlation(a, b)) < 0.05


def test_energy_is_preserved_per_frame(signal):
    """Documents the known leak: each frame keeps its energy (Parseval)."""
    y, n = encrypt_samples(signal, os.urandom(32), os.urandom(16))
    e1, e2 = metrics.frame_energy(signal), metrics.frame_energy(y)
    assert metrics.correlation(e1, e2[:len(e1)]) > 0.99


def test_shuffle_is_permutation():
    ks = Keystream(os.urandom(32), os.urandom(16))
    p = next_frame_params(ks, 255)
    assert sorted(p.perm.tolist()) == list(range(255))
    assert 0 <= p.hop < 255 and np.all((p.phase >= 0) & (p.phase < 2 * np.pi))


def test_shuffle_deterministic():
    k, n0 = os.urandom(32), os.urandom(16)
    a = next_frame_params(Keystream(k, n0), 255).perm
    b = next_frame_params(Keystream(k, n0), 255).perm
    assert np.array_equal(a, b)


def test_fisher_yates_uniform_small():
    rng = np.random.default_rng(0)
    counts = {}
    for _ in range(6000):
        key = tuple(fisher_yates(rng.integers(0, 2**63, size=3, dtype=np.uint64), 3))
        counts[key] = counts.get(key, 0) + 1
    assert len(counts) == 6 and all(800 < c < 1200 for c in counts.values())


def test_bad_key_sizes():
    with pytest.raises(ValueError):
        Keystream(b"short", os.urandom(16))
    with pytest.raises(ValueError):
        Keystream(os.urandom(32), b"short")


def test_each_layer_has_exact_inverse():
    from cipherwave.freqcrypt import hop, mask_phase, permute, unhop, unmask_phase, unpermute
    rng = np.random.default_rng(7)
    b = rng.standard_normal(255) + 1j * rng.standard_normal(255)
    p = next_frame_params(Keystream(os.urandom(32), os.urandom(16)), 255)
    assert np.allclose(unhop(hop(b, p.hop), p.hop), b)
    assert np.allclose(unpermute(permute(b, p.perm), p.perm), b)
    assert np.allclose(unmask_phase(mask_phase(b, p.phase), p.phase), b)
    assert np.allclose(np.abs(mask_phase(b, p.phase)), np.abs(b))   # phase mask keeps sizes (the energy leak)
