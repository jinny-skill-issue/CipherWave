"""The .cwv file format: signed header + encrypted samples + HMAC-SHA256 tag.

Layout (big-endian integers):
  magic        4   b"CWv1"
  mode         1   0 = full, 1 = weak
  sample_rate  4
  n_samples    4   original length before padding
  salt        16   HKDF salt
  nonce       16   AES-CTR nonce, fresh per file
  eph_pub     32   sender's ephemeral X25519 public key
  sender_pub  32   sender's Ed25519 public key
  recipient   32   SHA-256 fingerprint of the recipient identity
  signature   64   Ed25519 by sender over all fields above
  samples      4*k encrypted samples, float32 little-endian
  tag         32   HMAC-SHA256(k_mac, everything above)
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

import numpy as np
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .freqcrypt import MODE_FULL, MODE_WEAK, decrypt_samples, encrypt_samples
from .keys import AuthenticationError, Identity, PublicIdentity, RAW, derive_keys, verify_signature

MAGIC = b"CWv1"
_FIXED = struct.Struct(">4sBII16s16s32s32s32s")   # everything before the signature
SIG_LEN, TAG_LEN = 64, 32
HEADER_LEN = _FIXED.size + SIG_LEN
_MODES = {MODE_FULL: 0, MODE_WEAK: 1}
_MODES_INV = {v: k for k, v in _MODES.items()}


class IntegrityError(Exception):
    """The HMAC tag did not match: the file was changed or the key is wrong."""


@dataclass
class Header:
    mode: str
    sample_rate: int
    n_samples: int
    salt: bytes
    nonce: bytes
    eph_pub: bytes
    sender_pub: bytes
    recipient_fp: bytes
    signature: bytes

    def fixed_bytes(self) -> bytes:
        return _FIXED.pack(MAGIC, _MODES[self.mode], self.sample_rate, self.n_samples, self.salt,
                           self.nonce, self.eph_pub, self.sender_pub, self.recipient_fp)


def _context(eph_pub: bytes, recipient: PublicIdentity) -> bytes:
    return eph_pub + recipient.dh_pub


def seal(x: np.ndarray, sample_rate: int, sender: Identity, recipient: PublicIdentity,
         mode: str = MODE_FULL) -> bytes:
    """Encrypt a signal for one recipient and return the .cwv bytes."""
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(**RAW)
    salt, nonce = os.urandom(16), os.urandom(16)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient.dh_pub))
    k_stream, k_mac = derive_keys(shared, salt, _context(eph_pub, recipient))

    y, n = encrypt_samples(x, k_stream, nonce, mode)
    h = Header(mode, int(sample_rate), n, salt, nonce, eph_pub, sender.public.sign_pub,
               recipient.fingerprint_bytes, b"")
    fixed = h.fixed_bytes()
    body = fixed + sender.sign_key.sign(fixed) + y.astype("<f4").tobytes()
    return body + hmac.new(k_mac, body, hashlib.sha256).digest()


def parse_header(blob: bytes) -> Header:
    if len(blob) < HEADER_LEN + TAG_LEN or blob[:4] != MAGIC:
        raise ValueError("not a CipherWave v1 file")
    magic, mode, sr, n, salt, nonce, eph, spub, rfp = _FIXED.unpack_from(blob)
    if mode not in _MODES_INV:
        raise ValueError("unknown mode byte")
    sig = blob[_FIXED.size:HEADER_LEN]
    return Header(_MODES_INV[mode], sr, n, salt, nonce, eph, spub, rfp, sig)


def open_sealed(blob: bytes, recipient: Identity, expected_sender: PublicIdentity | None = None):
    """Check everything, then decrypt. Returns (samples, sample_rate, header).

    Order: parse -> sender signature -> sender is trusted -> addressed to me -> HMAC -> decrypt.
    Nothing is decrypted unless every check passes.
    """
    h = parse_header(blob)
    verify_signature(h.sender_pub, h.signature, h.fixed_bytes())
    if expected_sender is not None and not hmac.compare_digest(h.sender_pub, expected_sender.sign_pub):
        raise AuthenticationError("file was signed by someone other than the expected sender")
    me = recipient.public
    if not hmac.compare_digest(h.recipient_fp, me.fingerprint_bytes):
        raise AuthenticationError("file is not addressed to this identity")

    shared = recipient.dh_key.exchange(X25519PublicKey.from_public_bytes(h.eph_pub))
    k_stream, k_mac = derive_keys(shared, h.salt, _context(h.eph_pub, me))
    body, tag = blob[:-TAG_LEN], blob[-TAG_LEN:]
    if not hmac.compare_digest(tag, hmac.new(k_mac, body, hashlib.sha256).digest()):
        raise IntegrityError("integrity check failed: file was modified or key is wrong")

    payload = np.frombuffer(body[HEADER_LEN:], dtype="<f4")
    return decrypt_samples(payload, h.n_samples, k_stream, h.nonce, h.mode), h.sample_rate, h


def ciphertext_samples(blob: bytes) -> np.ndarray:
    """What an interceptor sees: the encrypted samples, no key needed."""
    return np.frombuffer(blob[HEADER_LEN:-TAG_LEN], dtype="<f4").astype(np.float64)
