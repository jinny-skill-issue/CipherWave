# CipherWave Intelligence

**Keyed encryption and decryption of signal frequencies, tested against SIGINT-style attacks.**
Cryptography course project — Um Lyrithyreach, Cambodia Academy of Digital Technology (CADT), 2026.

CipherWave takes a signal (for example a voice recording), moves it into the frequency domain, and
scrambles the frequencies with a secret key in three layers:

1. **Frequency hopping** – the whole band is rotated by a keyed offset, new every 32 ms frame
2. **Band permutation** – the 255 frequency bins are shuffled with a keyed Fisher–Yates shuffle, new every frame
3. **Phase masking** – a keyed random phase is added to every bin

Every hop, shuffle and phase value comes from an **AES-256-CTR keystream**. Keys come from an
**X25519** key exchange and **HKDF-SHA256**. Files are signed with **Ed25519** and protected with
**HMAC-SHA256** (encrypt-then-MAC). The right key recovers the signal exactly; a wrong key gives noise.

A built-in **SIGINT interceptor** attacks the system with frequency analysis and known-plaintext attacks,
and an optional **Isolation Forest detector** flags unusual signals such as jamming tones.

## Install (Fedora)

```bash
sudo dnf install python3-pip portaudio espeak-ng      # portaudio: mic/speaker, espeak-ng: test speech
pip install -r requirements.txt
```

Other Linux / macOS / Windows: install Python 3.10+ and `pip install -r requirements.txt`.
`sounddevice` is only needed for recording and playback.

## Quick start

```bash
python3 scripts/make_samples.py          # 12 spoken test recordings -> samples/
python3 -m pytest -q                     # 34 tests
python3 -m cipherwave gui                # desktop demo
python3 scripts/evaluate.py              # full evaluation -> results/
```

## Command line

```bash
# identities (add --passphrase to encrypt the private keys)
python3 -m cipherwave keygen Alice --out keys/alice
python3 -m cipherwave keygen Bob   --out keys/bob

# Alice encrypts for Bob (--listen also writes a playable WAV of the encrypted signal)
python3 -m cipherwave encrypt samples/speech_00.wav --key keys/alice \
        --to keys/bob/identity.pub --out msg.cwv --listen encrypted.wav

# Bob verifies and decrypts
python3 -m cipherwave decrypt msg.cwv --key keys/bob --sender keys/alice/identity.pub --out decrypted.wav

python3 -m cipherwave inspect msg.cwv                       # header, no key needed
python3 -m cipherwave attack --known samples/speech_00.wav --secret samples/speech_01.wav \
        --profile samples/speech_0[4-9].wav                 # SIGINT experiments
python3 -m cipherwave detect suspicious.wav --train samples/*.wav
```

## Project layout

| Path | What it does |
|---|---|
| `cipherwave/keystream.py` | AES-256-CTR keystream → hop offset, Fisher–Yates permutation, phase mask per frame |
| `cipherwave/freqcrypt.py` | Frame → FFT → 3 keyed layers → IFFT, and the exact inverse |
| `cipherwave/keys.py` | Ed25519/X25519 identities, key files, fingerprints, HKDF, live session handshake |
| `cipherwave/container.py` | `.cwv` format: signed header, encrypted samples, HMAC tag |
| `cipherwave/interceptor.py` | Frequency-analysis, known-plaintext and per-frame known-plaintext attacks |
| `cipherwave/metrics.py` | Correlation, spectral similarity, SNR, frame energy, flatness |
| `cipherwave/detector.py` | Optional Isolation Forest weird-signal detector |
| `cipherwave/cli.py`, `gui.py` | Command line and PyQt6 desktop app |
| `scripts/` | Sample generation and full evaluation |
| `tests/` | pytest suite |

## `.cwv` file format

```
magic "CWv1" | mode | sample_rate | n_samples | salt(16) | nonce(16) | eph_pub(32) | sender_pub(32)
| recipient_fingerprint(32) | Ed25519 signature(64) | encrypted float32 samples | HMAC-SHA256 tag(32)
```
Decryption order: signature → expected sender → addressed to me → HMAC → decrypt. Nothing is decrypted unless all pass.

## Security notes (read before relying on it)

* **Leaks timing and loudness.** Each frame keeps its energy, so an interceptor can see when someone speaks.
* **Never reuse a nonce.** With a reused keystream the per-frame known-plaintext attack recovers the signal.
  The file format always uses a fresh ephemeral key and nonce.
* **File mode is not forward secret on the recipient side**: whoever steals Bob's `dh.key` can open old files
  sent to Bob. The live `Session` handshake (ephemeral on both sides) is forward secret.
* Exact decryption needs the encrypted samples to arrive unchanged; channel noise passes straight through.
* This is a course project, not audited software.
