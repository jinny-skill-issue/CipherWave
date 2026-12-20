import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _speechlike(seed, sr=16000, dur=3.0):
    rng = np.random.default_rng(seed)
    t = np.arange(int(sr * dur)) / sr
    f0 = rng.uniform(100, 220) + rng.uniform(30, 80) * np.sin(2 * np.pi * rng.uniform(0.3, 1.2) * t)
    ph = 2 * np.pi * np.cumsum(f0) / sr
    v = sum((rng.uniform(0.3, 1) / k) * np.sin(k * ph) for k in range(1, 14))
    env = (np.sin(2 * np.pi * rng.uniform(0.8, 2) * t + rng.uniform(0, 6)) > -0.2).astype(float)
    x = v * env + 0.02 * rng.standard_normal(len(t))
    return x / np.max(np.abs(x))


@pytest.fixture
def signal():
    return _speechlike(1)


@pytest.fixture
def clips():
    return [_speechlike(s) for s in range(2, 8)]
