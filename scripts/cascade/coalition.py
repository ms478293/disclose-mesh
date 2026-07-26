#!/usr/bin/env python3
"""coalition.py — Layer 3 — Coalition active-insurance carrier email."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _email_channel import run_email_channel

if __name__ == "__main__":
    run_email_channel("coalition", lambda r: "security@coalitioninc.com")
