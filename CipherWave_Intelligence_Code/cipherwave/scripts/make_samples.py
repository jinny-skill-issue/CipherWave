"""Create spoken test recordings with espeak-ng (Fedora: sudo dnf install espeak-ng)."""
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cipherwave import audio  # noqa: E402

SENTENCES = [
    "The inspection team will meet at the north gate at nine tonight.",
    "Move the supplies to the second warehouse before the rain starts.",
    "Our signal is encrypted, so anyone listening will only hear noise.",
    "Please confirm the new meeting point and keep this message private.",
    "The quick brown fox jumps over the lazy dog near the river bank.",
    "Change the radio channel every hour and report any strange signals.",
    "Cambodia Academy of Digital Technology, cryptography project demo.",
    "Do not share the key with anyone, even if they say it is urgent.",
    "Frequency hopping was first patented during the Second World War.",
    "Delivery will arrive on Friday morning at the main office building.",
    "Keep the backup files on the encrypted drive and lock the room.",
    "This recording is used only to test the security of the system.",
]
VOICES = ["en-us", "en-gb", "en-us+f3", "en-gb+m3"]


def main(out="samples"):
    if not shutil.which("espeak-ng"):
        sys.exit("espeak-ng not found. Install it first (Fedora: sudo dnf install espeak-ng).")
    out = Path(out)
    out.mkdir(exist_ok=True)
    for i, text in enumerate(SENTENCES):
        raw = out / f"_raw_{i:02d}.wav"
        subprocess.run(["espeak-ng", "-v", VOICES[i % len(VOICES)], "-s", "150", "-w", str(raw), text], check=True)
        x, sr = audio.load(raw, 16000)
        audio.save(out / f"speech_{i:02d}.wav", x, sr, normalize=True)
        raw.unlink()
    print(f"wrote {len(SENTENCES)} recordings to {out}/")


if __name__ == "__main__":
    main(*sys.argv[1:])
