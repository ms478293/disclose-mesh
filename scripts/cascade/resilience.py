#!/usr/bin/env python3
"""resilience.py — Layer 3 — Resilience active-insurance carrier email."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _email_channel import run_email_channel

if __name__ == "__main__":
    run_email_channel("resilience", lambda r: "security@resilience.com")
