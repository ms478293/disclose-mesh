#!/usr/bin/env python3
"""secureframe.py — Layer 3 — Secureframe compliance trust portal email."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _email_channel import run_email_channel

EXTRA = """This notice may be material to your customer's SOC2/ISO27001
attestation (CC7.1, A.12.6.1). Coordinated disclosure — NOT a public dump.
CSAF advisory feed: https://saviourr.org/csaf/"""

if __name__ == "__main__":
    run_email_channel("secureframe", lambda r: "trust@secureframe.com",
                      subject_template="DISCLOSE-MESH disclosure affecting Secureframe customer — {domain}",
                      extra_body=EXTRA)
