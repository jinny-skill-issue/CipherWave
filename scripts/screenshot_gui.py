"""Save a screenshot of the GUI after a scripted run (used for the report figures).

    QT_QPA_PLATFORM=offscreen python3 scripts/screenshot_gui.py results/gui_full.png
    QT_QPA_PLATFORM=offscreen python3 scripts/screenshot_gui.py results/gui_weak.png --weak
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PyQt6.QtCore import QTimer  # noqa: E402
from PyQt6.QtWidgets import QApplication  # noqa: E402

from cipherwave.gui import ROOT, Window, fallback_signal  # noqa: E402


def main(out: str, weak: bool):
    app = QApplication(sys.argv)
    w = Window()
    w.show()

    def run():
        sample = ROOT / "samples" / "speech_02.wav"
        if sample.exists():
            w.load(path=str(sample))
        else:
            w.set_signal(fallback_signal(), 16000, "test signal")
        w.weak.setChecked(weak)
        w.encrypt(); w.tamper(); w.decrypt_bob(); w.attack()
        QTimer.singleShot(300, lambda: (w.grab().save(out), app.quit()))

    QTimer.singleShot(200, run)
    app.exec()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "gui.png", "--weak" in sys.argv)
