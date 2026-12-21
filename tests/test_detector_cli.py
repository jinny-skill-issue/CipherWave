import numpy as np

from cipherwave import audio
from cipherwave.cli import main
from cipherwave.detector import SignalDetector, inject


def test_detector_flags_injected_burst(clips):
    det = SignalDetector().fit(clips[1:], 16000)
    assert det.flag(clips[0], 16000).mean() <= 0.1                 # quiet on a normal clip
    for kind in ("burst", "tone", "sweep"):
        x = inject(clips[0], 16000, kind, 1.0, 1.0)
        # windows 4..7 cover 1.0-2.0 s; lower score = more abnormal
        assert det.scores(x, 16000)[4:8].mean() < det.scores(clips[0], 16000)[4:8].mean()


def test_cli_end_to_end(tmp_path, signal, capsys):
    audio.save(tmp_path / "in.wav", signal, 16000)
    main(["keygen", "Alice", "--out", str(tmp_path / "alice")])
    main(["keygen", "Bob", "--out", str(tmp_path / "bob")])
    main(["encrypt", str(tmp_path / "in.wav"), "--key", str(tmp_path / "alice"),
          "--to", str(tmp_path / "bob" / "identity.pub"), "--out", str(tmp_path / "msg.cwv"),
          "--listen", str(tmp_path / "enc.wav")])
    main(["decrypt", str(tmp_path / "msg.cwv"), "--key", str(tmp_path / "bob"),
          "--sender", str(tmp_path / "alice" / "identity.pub"), "--out", str(tmp_path / "out.wav")])
    x, _ = audio.load(tmp_path / "in.wav")
    y, _ = audio.load(tmp_path / "out.wav")
    assert np.max(np.abs(x - y)) < 1e-3          # 16-bit WAV output
    assert "decrypted" in capsys.readouterr().out


def test_demo_runs(tmp_path, capsys):
    from cipherwave.demo import run
    run(pause=False, out=str(tmp_path / "demo"))
    out = capsys.readouterr().out
    assert "rejected before decryption" in out and "Done." in out
    assert (tmp_path / "demo" / "demo.png").exists()
