"""Identities, key files, fingerprints, key derivation and the live session handshake."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
HKDF_INFO = b"CipherWave v1 frequency encryption"


class AuthenticationError(Exception):
    """A signature or identity check failed."""


def _pub_bytes(k) -> bytes:
    return k.public_bytes(**RAW)


@dataclass(frozen=True)
class PublicIdentity:
    name: str
    sign_pub: bytes      # Ed25519, 32 bytes
    dh_pub: bytes        # X25519, 32 bytes

    @property
    def fingerprint_bytes(self) -> bytes:
        return hashlib.sha256(b"CW-ID" + self.sign_pub + self.dh_pub).digest()

    @property
    def fingerprint(self) -> str:
        h = self.fingerprint_bytes[:16].hex().upper()
        return " ".join(h[i:i + 4] for i in range(0, 32, 4))

    def to_json(self) -> str:
        return json.dumps({"name": self.name, "sign_pub": self.sign_pub.hex(), "dh_pub": self.dh_pub.hex()}, indent=2)

    @staticmethod
    def from_json(text: str) -> "PublicIdentity":
        d = json.loads(text)
        return PublicIdentity(d["name"], bytes.fromhex(d["sign_pub"]), bytes.fromhex(d["dh_pub"]))

    @staticmethod
    def load(path: str | Path) -> "PublicIdentity":
        return PublicIdentity.from_json(Path(path).read_text())


class Identity:
    """A user's long-term keys: Ed25519 for signing, X25519 for receiving encrypted signals."""

    def __init__(self, name: str, sign_key: Ed25519PrivateKey, dh_key: X25519PrivateKey):
        self.name, self.sign_key, self.dh_key = name, sign_key, dh_key

    @staticmethod
    def generate(name: str) -> "Identity":
        return Identity(name, Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @property
    def public(self) -> PublicIdentity:
        return PublicIdentity(self.name, _pub_bytes(self.sign_key.public_key()), _pub_bytes(self.dh_key.public_key()))

    # ---- storage ----
    def save(self, folder: str | Path, passphrase: bytes | None = None) -> None:
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        enc = serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
        for fname, key in (("sign.key", self.sign_key), ("dh.key", self.dh_key)):
            p = folder / fname
            p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc))
            p.chmod(0o600)
        (folder / "identity.pub").write_text(self.public.to_json())
        (folder / "name.txt").write_text(self.name)

    @staticmethod
    def load(folder: str | Path, passphrase: bytes | None = None) -> "Identity":
        folder = Path(folder)
        sign = serialization.load_pem_private_key((folder / "sign.key").read_bytes(), passphrase)
        dh = serialization.load_pem_private_key((folder / "dh.key").read_bytes(), passphrase)
        if not isinstance(sign, Ed25519PrivateKey) or not isinstance(dh, X25519PrivateKey):
            raise ValueError("wrong key types in identity folder")
        return Identity((folder / "name.txt").read_text().strip(), sign, dh)


def derive_keys(shared_secret: bytes, salt: bytes, context: bytes) -> tuple[bytes, bytes]:
    """HKDF-SHA256 -> (k_stream, k_mac), two independent 256-bit keys."""
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=HKDF_INFO + context).derive(shared_secret)
    return okm[:32], okm[32:]


def verify_signature(sign_pub: bytes, signature: bytes, data: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(sign_pub).verify(signature, data)
    except InvalidSignature as e:
        raise AuthenticationError("signature check failed") from e


# ---------------- live session handshake (ephemeral-ephemeral, forward secret) ----------------
@dataclass
class HandshakeOffer:
    eph_pub: bytes
    signature: bytes      # Ed25519 over b"CW-HS" + eph_pub


class Session:
    """One side of a live session. Both sides make an offer, exchange, and finish."""

    def __init__(self, me: Identity):
        self.me = me
        self._eph = X25519PrivateKey.generate()

    def offer(self) -> HandshakeOffer:
        eph_pub = _pub_bytes(self._eph.public_key())
        return HandshakeOffer(eph_pub, self.me.sign_key.sign(b"CW-HS" + eph_pub))

    def finish(self, peer: PublicIdentity, peer_offer: HandshakeOffer, salt: bytes) -> tuple[bytes, bytes]:
        verify_signature(peer.sign_pub, peer_offer.signature, b"CW-HS" + peer_offer.eph_pub)
        shared = self._eph.exchange(X25519PublicKey.from_public_bytes(peer_offer.eph_pub))
        mine = _pub_bytes(self._eph.public_key())
        context = b"".join(sorted([mine, peer_offer.eph_pub]))
        self._eph = None        # forget the ephemeral key: forward secrecy
        return derive_keys(shared, salt, context)
