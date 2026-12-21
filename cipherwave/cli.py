"""Command-line interface.  Run `python -m cipherwave --help`."""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

import numpy as np

from . import __version__, audio, container, interceptor, metrics
from .container import IntegrityError
from .freqcrypt import MODE_FULL, MODE_WEAK, encrypt_samples
from .keys import AuthenticationError, Identity, PublicIdentity

OK, BAD = "\033[32m✓\033[0m", "\033[31m✗\033[0m"


def _pass(args, confirm=False) -> bytes | None:
    if not getattr(args, "passphrase", False):
        return None
    p = getpass.getpass("Passphrase: ")
    if confirm and p != getpass.getpass("Repeat passphrase: "):
        sys.exit("passphrases do not match")
    return p.encode()


def cmd_keygen(args):
    ident = Identity.generate(args.name)
    ident.save(args.out, _pass(args, confirm=True))
    print(f"{OK} identity '{args.name}' saved to {args.out}/")
    print(f"  share this public file: {Path(args.out) / 'identity.pub'}")
    print(f"  fingerprint: {ident.public.fingerprint}  (check it in person)")


def cmd_encrypt(args):
    me = Identity.load(args.key, _pass(args))
    to = PublicIdentity.load(args.to)
    x, sr = audio.load(args.input)
    blob = container.seal(x, sr, me, to, MODE_WEAK if args.weak else MODE_FULL)
    Path(args.out).write_bytes(blob)
    print(f"{OK} encrypted {len(x) / sr:.1f} s of audio for '{to.name}' -> {args.out} ({len(blob):,} bytes)")
    if args.listen:
        audio.save(args.listen, container.ciphertext_samples(blob), sr, normalize=True)
        print(f"  listening copy of the encrypted signal -> {args.listen}")


def cmd_decrypt(args):
    me = Identity.load(args.key, _pass(args))
    sender = PublicIdentity.load(args.sender) if args.sender else None
    try:
        x, sr, h = container.open_sealed(Path(args.input).read_bytes(), me, sender)
    except (AuthenticationError, IntegrityError, ValueError) as e:
        sys.exit(f"{BAD} rejected: {e}")
    audio.save(args.out, x, sr)
    print(f"{OK} signature, recipient and HMAC checks passed")
    print(f"{OK} decrypted {len(x) / sr:.1f} s -> {args.out}")


def cmd_inspect(args):
    blob = Path(args.input).read_bytes()
    h = container.parse_header(blob)
    print(f"mode         : {h.mode}")
    print(f"sample rate  : {h.sample_rate} Hz")
    print(f"duration     : {h.n_samples / h.sample_rate:.2f} s")
    print(f"nonce        : {h.nonce.hex()}")
    print(f"sender key   : {h.sender_pub.hex()[:32]}...")
    print(f"size         : {len(blob):,} bytes")


def cmd_attack(args):
    known, sr = audio.load(args.known)
    secret, _ = audio.load(args.secret)
    profile = interceptor.speech_profile([audio.load(p)[0] for p in args.profile]) if args.profile else \
        interceptor.speech_profile([known])
    key = os.urandom(32)
    n1, n2 = os.urandom(16), os.urandom(16)
    cases = [("weak scrambler (fixed pattern)", MODE_WEAK, n1, n1),
             ("CipherWave (fresh nonce)", MODE_FULL, n1, n2),
             ("CipherWave with NONCE REUSE", MODE_FULL, n1, n1)]
    print("spectral similarity to the secret recording (1.0 = fully recovered, 0.0 = nothing)\n")
    print(f"{'scheme':32s} {'freq-analysis':>14s} {'known-plain':>12s} {'per-frame KP':>13s}")
    for name, mode, na, nb in cases:
        ky, _ = encrypt_samples(known, key, na, mode)
        sy, n = encrypt_samples(secret, key, nb, mode)
        r = [interceptor.frequency_analysis_attack(sy, n, profile),
             interceptor.known_plaintext_static(known, ky, sy, n),
             interceptor.known_plaintext_framewise(known, ky, sy, n)]
        s = [metrics.spectrogram_correlation(secret, v) for v in r]
        print(f"{name:32s} {s[0]:14.3f} {s[1]:12.3f} {s[2]:13.3f}")
        if args.out:
            best = r[int(np.argmax(s))]
            p = Path(args.out) / f"recovered_{mode}_{'reuse' if na == nb and mode == MODE_FULL else 'ok'}.wav"
            p.parent.mkdir(parents=True, exist_ok=True)
            audio.save(p, best, sr, normalize=True)


def cmd_detect(args):
    from .detector import SignalDetector
    normal = [audio.load(p)[0] for p in args.train]
    x, sr = audio.load(args.input)
    det = SignalDetector().fit(normal, sr)
    flags = det.flag(x, sr)
    if not flags.any():
        print(f"{OK} no unusual signal found")
    for i in np.flatnonzero(flags):
        print(f"{BAD} unusual signal at {i * 0.25:.2f}-{(i + 1) * 0.25:.2f} s")


def cmd_demo(args):
    from .demo import run
    run(pause=not args.no_pause, sample=args.sample, out=args.out)


def cmd_gui(_args):
    from .gui import main
    main()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cipherwave", description="Encrypt and decrypt signal frequencies.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen", help="create an identity (signing + receiving keys)")
    s.add_argument("name"); s.add_argument("--out", required=True)
    s.add_argument("--passphrase", action="store_true", help="protect private keys with a passphrase")
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("encrypt", help="encrypt a WAV file for one recipient")
    s.add_argument("input"); s.add_argument("--key", required=True, help="your identity folder")
    s.add_argument("--to", required=True, help="recipient's identity.pub"); s.add_argument("--out", required=True)
    s.add_argument("--listen", help="also save a playable WAV of the encrypted signal")
    s.add_argument("--weak", action="store_true", help="use the weak fixed-pattern scrambler (for comparison only)")
    s.add_argument("--passphrase", action="store_true"); s.set_defaults(fn=cmd_encrypt)

    s = sub.add_parser("decrypt", help="verify and decrypt a .cwv file")
    s.add_argument("input"); s.add_argument("--key", required=True, help="your identity folder")
    s.add_argument("--sender", help="expected sender's identity.pub"); s.add_argument("--out", required=True)
    s.add_argument("--passphrase", action="store_true"); s.set_defaults(fn=cmd_decrypt)

    s = sub.add_parser("inspect", help="show a .cwv header (no key needed)")
    s.add_argument("input"); s.set_defaults(fn=cmd_inspect)

    s = sub.add_parser("attack", help="run the SIGINT interceptor experiments")
    s.add_argument("--known", required=True, help="recording the attacker already knows")
    s.add_argument("--secret", required=True, help="recording the attacker wants")
    s.add_argument("--profile", nargs="*", help="other speech recordings for frequency analysis")
    s.add_argument("--out", help="folder to save the attacker's best recovery")
    s.set_defaults(fn=cmd_attack)

    s = sub.add_parser("detect", help="flag unusual signals (Isolation Forest)")
    s.add_argument("input"); s.add_argument("--train", nargs="+", required=True, help="normal recordings")
    s.set_defaults(fn=cmd_detect)

    s = sub.add_parser("demo", help="step-by-step terminal demo for presentations")
    s.add_argument("--no-pause", action="store_true", help="do not wait for Enter between steps")
    s.add_argument("--sample", default="speech_02.wav", help="file in samples/ to use as the secret")
    s.add_argument("--out", default="demo_out", help="folder for the WAV files and figure")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("gui", help="open the desktop demo"); s.set_defaults(fn=cmd_gui)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
