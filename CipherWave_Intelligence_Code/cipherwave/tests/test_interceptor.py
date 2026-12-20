import os

from cipherwave import interceptor as ic
from cipherwave import metrics
from cipherwave.freqcrypt import MODE_FULL, MODE_WEAK, encrypt_samples


def _pair(known, secret, mode, reuse):
    k = os.urandom(32)
    na = os.urandom(16)
    nb = na if reuse else os.urandom(16)
    ky, _ = encrypt_samples(known, k, na, mode)
    sy, n = encrypt_samples(secret, k, nb, mode)
    return ky, sy, n


def test_weak_scheme_broken_by_known_plaintext(clips):
    known, secret = clips[0], clips[1]
    ky, sy, n = _pair(known, secret, MODE_WEAK, reuse=True)
    rec = ic.known_plaintext_static(known, ky, sy, n)
    assert metrics.spectrogram_correlation(secret, rec) > 0.9


def test_full_scheme_resists_all_attacks(clips):
    known, secret = clips[0], clips[1]
    ky, sy, n = _pair(known, secret, MODE_FULL, reuse=False)
    for rec in (ic.known_plaintext_static(known, ky, sy, n),
                ic.known_plaintext_framewise(known, ky, sy, n),
                ic.frequency_analysis_attack(sy, n, ic.speech_profile(clips[2:]))):
        assert abs(metrics.spectrogram_correlation(secret, rec)) < 0.1


def test_nonce_reuse_breaks_full_scheme(clips):
    known, secret = clips[0], clips[1]
    ky, sy, n = _pair(known, secret, MODE_FULL, reuse=True)
    rec = ic.known_plaintext_framewise(known, ky, sy, n)
    assert metrics.spectrogram_correlation(secret, rec) > 0.5
