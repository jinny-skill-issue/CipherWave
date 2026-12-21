# CipherWave — Live Demo Script (≈5 minutes)

## The night before

```bash
cd cipherwave
sudo dnf install python3-pip portaudio espeak-ng
pip install -r requirements.txt
python3 scripts/make_samples.py      # if samples/ is missing
python3 -m pytest -q                 # expect: 36 passed
python3 -m cipherwave gui            # click every button once, check sound plays
python3 -m cipherwave demo --no-pause   # backup demo works too
```
Plug in speakers. Make the terminal font big (Ctrl + +).

---

## Part 1 — GUI demo (3 min)  `python3 -m cipherwave gui`

| # | Click | Say |
|---|---|---|
| 1 | **Load WAV** → `samples/speech_02.wav` (or **Record 4 s** and speak) | "This is a normal voice. On the spectrogram you can see the harmonics of speech." |
| 2 | **Play original** | — |
| 3 | **Encrypt (Alice → Bob)** | "Every 32 ms, AES decides a new hop, a new shuffle of 255 frequency bins and a new phase for each one." |
| 4 | **Play encrypted** | "This is all an eavesdropper records. Similarity to the original: about zero." |
| 5 | **Decrypt with wrong key** | "Eve's key is rejected, and even forcing a wrong key just gives noise." |
| 6 | **Decrypt as Bob** → **Play decrypted** | "Signature, sender, recipient, HMAC all pass. Error is 10⁻⁸ — exact." |
| 7 | **Tamper 1 sample** | "One bit changed — rejected before decryption." |
| 8 | **Run interceptor** | "Our SIGINT attacker tries three attacks. All fail." |
| 9 | Tick **Weak scrambler mode** → **Encrypt** → **Run interceptor** | "Same three operations, but a fixed pattern like old scramblers. The attacker recovers it **perfectly** from one known recording. That's why the keystream matters." |

## Part 2 — Terminal (1–2 min)  `python3 -m cipherwave demo`

Press Enter through the steps. Stop on **STEP 7** and point at the table:

```
scheme                         freq-analysis  known-plain  per-frame
weak scrambler (fixed)                  0.29         1.00       0.74  BROKEN
CipherWave (fresh nonce)                0.02         0.02       0.01  safe
CipherWave, NONCE REUSED                0.02        -0.01       0.75  BROKEN
```
Say: *"Last row: if you ever reuse a nonce, even CipherWave breaks — the same mistake that
breaks AES-CTR and GCM in the real world. Our file format makes a fresh one every time."*

(Numbers change slightly each run because keys are random.)

## Part 3 — Code (only if asked)

Open `cipherwave/freqcrypt.py` and show `encrypt_frame` and `decrypt_frame` side by side:
*"Five lines each. Decrypt is just the inverses in reverse order."*

## If something breaks

| Problem | Fix |
|---|---|
| No sound / Record greyed out | `pip install sounddevice` and `sudo dnf install portaudio`; or skip audio, the spectrograms tell the story |
| GUI won't open | Use `python3 -m cipherwave demo` and open `demo_out/demo.png` |
| `samples/` missing | `python3 scripts/make_samples.py`, or record with the mic |
| Everything fails | Show `results/gui_full.png`, `results/gui_weak.png` and the report figures |
