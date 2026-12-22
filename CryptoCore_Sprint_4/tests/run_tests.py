"""Run all unit and integration tests with one command: python tests/run_tests.py."""
import subprocess
import sys
from pathlib import Path
raise SystemExit(subprocess.call([sys.executable,'-m','pytest','-q',str(Path(__file__).parent)]))
