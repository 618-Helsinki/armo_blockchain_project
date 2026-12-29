import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
VECTORS = ROOT / "tests" / "vectors"


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: tests longs (1 024 vecteurs Ed25519, LLL 16 bits)")
