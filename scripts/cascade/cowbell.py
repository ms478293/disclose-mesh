#!/usr/bin/env python3
"""cowbell.py — Layer 3 — Cowbell active-insurance carrier email."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _email_channel import run_email_channel

if __name__ == "__main__":
    run_email_channel("cowbell", lambda r: "security@cowbellcyber.com")
