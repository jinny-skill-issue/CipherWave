# CipherWave — Code Guide

Read this once and you can explain every part of the code. Read the files in the order below.

## The big picture in one sentence

> Cut the sound into 32 ms frames → FFT each frame into 255 frequency bins → a secret
> keystream **hops, shuffles and phase-rotates** those bins → inverse FFT back to sound.
> Decryption does the inverse steps in reverse order with the same keystream.

```
sender:   audio ─▶ frames ─▶ FFT ─▶ hop ─▶ permute ─▶ phase mask ─▶ IFFT ─▶ encrypted audio
receiver: encrypted ─▶ FFT ─▶ unmask ─▶ unpermute ─▶ unhop ─▶ IFFT ─▶ original audio
                         ▲ the same AES-256-CTR keystream decides every step on both sides ▲
```

## Folder map

```
cipherwave/
  keystream.py    ① key → random numbers (hop, shuffle, phase) per frame
  freqcrypt.py    ② THE CORE: the 3 layers + encrypt/decrypt of a whole signal
  keys.py         ③ identities (Alice/Bob), key files, HKDF, live handshake
  container.py    ④ the .cwv file: signature + encrypted samples + HMAC
  interceptor.py  ⑤ the attacker (SIGINT): 3 attacks
  metrics.py        how we measure "similar" / "exact"
  detector.py       optional: weird-signal detector (Isolation Forest)
  audio.py          load / save / record / play WAV
  cli.py            terminal commands (keygen, encrypt, decrypt, attack, demo, gui…)
  demo.py           the 8-step presentation demo
  gui.py            PyQt6 desktop app
tests/            36 automated tests (python3 -m pytest -q)
scripts/          make_samples.py, evaluate.py, screenshot_gui.py
results/          numbers + figures used in the report
```

---

## ① `keystream.py` — turning a key into decisions (49 lines)

**Job:** the key itself never touches the audio. It feeds AES-256 in counter mode, which
pours out an endless stream of random-looking bytes. Same key + same nonce → exactly the
same bytes, in the same order, on both sides.

| Code | What it does |
|---|---|
| `Keystream(key, nonce)` | Sets up AES-256-CTR. Key must be 32 bytes, nonce 16 bytes. |
| `read_u64(count)` | Reads the next `count` random 64-bit numbers from the stream. |
| `fisher_yates(draws, n)` | Classic shuffle: walk backwards, swap item `i` with a random item `j ≤ i`. Gives a fair random order of 0…254. |
| `next_frame_params(ks, 255)` | Reads 511 numbers for one frame: **1 hop offset**, **255 for the shuffle**, **255 phase angles** (0 to 2π). |

**Say in the presentation:** *"The security comes from AES-256. Predicting our shuffles
without the key is as hard as predicting AES's output."*

---

## ② `freqcrypt.py` — the heart (≈120 lines) ⭐ know this file best

**Constants (top of file)**
- `FRAME = 512` samples = 32 ms at 16 kHz
- FFT of 512 samples gives 257 bins; we encrypt bins **1 to 255** (`LO, HI`).
  Bin 0 (0 Hz) and bin 256 (8 kHz, "Nyquist") must stay real numbers, so we leave them alone.
- Each bin is 16000 / 512 = **31.25 Hz** wide.

**The three layers — each with its inverse (lines 30–57)**

| Layer | Encrypt | Decrypt | Plain English |
|---|---|---|---|
| 1 hop | `np.roll(bins, offset)` | `np.roll(bins, -offset)` | slide the whole band sideways, wrap around |
| 2 permute | `bins[perm]` | `out[perm] = bins` | shuffle the bins like cards / put each card back |
| 3 phase | `bins * e^(i·phase)` | `bins * e^(−i·phase)` | rotate each bin's timing by a secret angle / rotate back |

Note: none of the layers change a bin's **size** (magnitude). That's why loudness/timing leak.

**One frame (lines 60–80)** — `encrypt_frame` and `decrypt_frame` are mirror images:
```python
X = np.fft.rfft(frame)      # sound → frequencies
B = X[LO:HI]                # the 255 bins
B = hop(B, p.hop)           # layer 1
B = permute(B, p.perm)      # layer 2
B = mask_phase(B, p.phase)  # layer 3
X[LO:HI] = B
return np.fft.irfft(X, FRAME)   # frequencies → sound
```

**Whole signal (lines 83–120)**
- `frame_signal` cuts the audio into 512-sample frames and zero-pads the last one.
- `frame_params` is the **only difference between weak and full mode**:
  - `full`: new hop/shuffle/phase **every frame**
  - `weak`: one hop/shuffle drawn **once and reused** (and no phase) — like old scramblers
- `encrypt_samples` / `decrypt_samples` loop over frames.

**Why is decryption exact?** Frames don't overlap, and `irfft` then `rfft` gives back the
same numbers. Error is ~10⁻¹⁶ (pure rounding).

---

## ③ `keys.py` — who is who (128 lines)

- **`Identity`** = a person's 2 private keys:
  - **Ed25519** → *signing* ("this really came from Alice")
  - **X25519** → *receiving* (used to agree on a secret)
  - `save(folder, passphrase)` writes them as PEM files (encrypted if passphrase given, permission 600).
- **`PublicIdentity`** = the shareable half (`identity.pub`, JSON) + a **fingerprint** (8 groups
  of 4 hex chars) people compare in person.
- **`derive_keys(shared, salt, context)`** = **HKDF-SHA256** → 64 bytes → split into
  `k_stream` (for the keystream) and `k_mac` (for the HMAC). Two jobs, two keys.
- **`Session`** = live mode: both sides make throwaway X25519 keys, sign them, swap, verify,
  then **delete** them (`self._eph = None`) → forward secrecy.

---

## ④ `container.py` — the `.cwv` file (117 lines)

**`seal(x, sr, sender, recipient)`** — Alice encrypting for Bob:
1. make a throwaway X25519 key (`eph`), plus random `salt` and `nonce`
2. `eph` + Bob's public X25519 → shared secret → `derive_keys` → `k_stream`, `k_mac`
3. `encrypt_samples(x, k_stream, nonce)` ← calls the core
4. build the header (magic, mode, sample rate, length, salt, nonce, eph_pub, Alice's key, Bob's fingerprint)
5. **Alice signs** the header with Ed25519
6. append the encrypted samples (float32), then **HMAC-SHA256** over everything

**`open_sealed(blob, bob, expected_sender)`** — checks in this exact order, and only decrypts at the end:
1. parse header → 2. **signature** valid? → 3. signed by the **expected sender**? →
4. addressed to **me**? → 5. **HMAC** matches? → 6. decrypt

Any failure raises `AuthenticationError` or `IntegrityError` and **nothing is decrypted**.

`ciphertext_samples(blob)` = what Eve sees (encrypted audio, no key needed).

---

## ⑤ `interceptor.py` — the attacker (75 lines)

All attacks work in the frequency domain (`_bins` = FFT of every frame).

| Attack | Attacker has | How | Beats |
|---|---|---|---|
| `frequency_analysis_attack` | only the ciphertext + some normal speech | ranks bins by average loudness and matches them to normal speech's ranking (like letter-frequency analysis) | weak (partly) |
| `known_plaintext_static` | 1 recording they already know + its ciphertext | finds which encrypted bin moves like which original bin → learns **one** mapping → applies it to the secret | weak (fully) |
| `known_plaintext_framewise` | same | learns a mapping **and** phase **for every frame index** by sorting magnitudes | full mode **only if the nonce is reused** |

Why full mode survives: each message has a fresh nonce → a completely new pattern for every
frame, so what the attacker learns from one recording is useless for any other.

---

## Helpers (skim)

- **`metrics.py`** — `spectrogram_correlation` is the main score: compares *which frequencies
  rise and fall when*, after removing loudness and the average speech shape.
  1 = same content, 0 = nothing. A clean recording + 20 dB noise scores ≈ 0.65.
- **`detector.py`** — 7 features per 0.25 s window (dominant freq, loudness, flatness,
  centroid, high-freq energy, peakiness) → Isolation Forest learns "normal" → flags outliers.
  Silent windows are skipped.
- **`cli.py`** — `argparse` sub-commands, each a small `cmd_*` function.
- **`demo.py`** — the 8 presentation steps, calling the modules above.
- **`gui.py`** — buttons call the same functions; 4 matplotlib spectrograms.

## Likely questions and short answers

| Question | Answer |
|---|---|
| Which radio band? | None directly. We encrypt the **0–8 kHz baseband** before it goes onto any carrier (HF/VHF/UHF). |
| Why AES-CTR and not AES-GCM? | We need a *stream of random numbers* to drive shuffles, not to encrypt bytes. CTR gives that. Integrity comes separately from HMAC (encrypt-then-MAC). |
| Why HMAC if we have a signature? | Signature proves *who* sent the header; HMAC proves *nothing* in the samples changed, and it's checked before decrypting. |
| Can't they brute-force 255! shuffles? | They'd attack the key instead: 2²⁵⁶ AES keys. Impossible either way. |
| What's the weakness? | Loudness and timing leak (each frame keeps its energy). Nonce reuse would break it, but the software never reuses one. |
| Why is the weak mode in the code? | To prove *why* old scramblers failed — same 3 operations, but a fixed pattern. |
