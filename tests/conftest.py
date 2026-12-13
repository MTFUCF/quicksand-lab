import os
import sys
import tempfile
from pathlib import Path

# The app reads these at import time.
os.environ.setdefault("LEDGER_DATA_DIR", tempfile.mkdtemp(prefix="ledger-test-"))
os.environ.setdefault("LEDGER_ADMIN_KEY", "test-ops-key")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
