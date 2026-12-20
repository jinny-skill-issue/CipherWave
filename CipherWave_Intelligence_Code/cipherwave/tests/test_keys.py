import os

import pytest

from cipherwave.keys import AuthenticationError, HandshakeOffer, Identity, PublicIdentity, Session


def test_save_load_with_passphrase(tmp_path):
    a = Identity.generate("Alice")
    a.save(tmp_path / "alice", b"correct horse")
    b = Identity.load(tmp_path / "alice", b"correct horse")
    assert b.public == a.public
    with pytest.raises(Exception):
        Identity.load(tmp_path / "alice", b"wrong")
    assert (tmp_path / "alice" / "sign.key").stat().st_mode & 0o077 == 0


def test_public_file_roundtrip(tmp_path):
    a = Identity.generate("Alice")
    a.save(tmp_path / "a")
    p = PublicIdentity.load(tmp_path / "a" / "identity.pub")
    assert p == a.public and len(p.fingerprint.split()) == 8


def test_session_handshake_agrees():
    alice, bob = Identity.generate("A"), Identity.generate("B")
    sa, sb = Session(alice), Session(bob)
    oa, ob = sa.offer(), sb.offer()
    salt = os.urandom(16)
    assert sa.finish(bob.public, ob, salt) == sb.finish(alice.public, oa, salt)


def test_session_mitm_detected():
    alice, bob, eve = Identity.generate("A"), Identity.generate("B"), Identity.generate("E")
    sa, se = Session(alice), Session(eve)
    forged = HandshakeOffer(se.offer().eph_pub, se.offer().signature)  # signed by Eve, claims to be Bob
    with pytest.raises(AuthenticationError):
        sa.finish(bob.public, forged, os.urandom(16))
