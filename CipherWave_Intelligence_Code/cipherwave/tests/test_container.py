import pytest

from cipherwave import container, metrics
from cipherwave.container import HEADER_LEN, IntegrityError
from cipherwave.keys import AuthenticationError, Identity


@pytest.fixture(scope="module")
def people():
    return Identity.generate("Alice"), Identity.generate("Bob"), Identity.generate("Eve")


def test_roundtrip(signal, people):
    alice, bob, _ = people
    blob = container.seal(signal, 16000, alice, bob.public)
    x, sr, h = container.open_sealed(blob, bob, alice.public)
    assert sr == 16000 and h.mode == "full"
    assert metrics.max_abs_error(signal, x) < 1e-6        # float32 storage


def test_interceptor_view_is_noise(signal, people):
    alice, bob, _ = people
    y = container.ciphertext_samples(container.seal(signal, 16000, alice, bob.public))
    assert abs(metrics.spectrogram_correlation(signal, y)) < 0.05


@pytest.mark.parametrize("where", ["payload", "tag"])
def test_tamper_rejected(signal, people, where):
    alice, bob, _ = people
    b = bytearray(container.seal(signal, 16000, alice, bob.public))
    b[HEADER_LEN + 1234 if where == "payload" else -1] ^= 1
    with pytest.raises(IntegrityError):
        container.open_sealed(bytes(b), bob, alice.public)


def test_header_tamper_rejected(signal, people):
    alice, bob, _ = people
    b = bytearray(container.seal(signal, 16000, alice, bob.public))
    b[9] ^= 1                                                # inside n_samples
    with pytest.raises(AuthenticationError):
        container.open_sealed(bytes(b), bob, alice.public)


def test_wrong_recipient(signal, people):
    alice, bob, eve = people
    blob = container.seal(signal, 16000, alice, bob.public)
    with pytest.raises(AuthenticationError):
        container.open_sealed(blob, eve)


def test_impersonation_rejected(signal, people):
    alice, bob, eve = people
    blob = container.seal(signal, 16000, eve, bob.public)   # Eve pretends to be Alice
    with pytest.raises(AuthenticationError):
        container.open_sealed(blob, bob, expected_sender=alice.public)


def test_each_file_unique(signal, people):
    alice, bob, _ = people
    a = container.ciphertext_samples(container.seal(signal, 16000, alice, bob.public))
    b = container.ciphertext_samples(container.seal(signal, 16000, alice, bob.public))
    assert abs(metrics.correlation(a, b)) < 0.05


def test_not_a_cwv_file(people):
    with pytest.raises(ValueError):
        container.open_sealed(b"hello" * 100, people[1])
