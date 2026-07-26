#!/usr/bin/env python3
"""vanta.py — Layer 3 — Vanta compliance trust portal email.

Threatens SOC2/ISO27001 control evidence. Body MUST clarify this is a
coordinated disclosure (NOT a public dump) and reference the CSAF feed.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _email_channel import run_email_channel

EXTRA = """This notice may be material to your customer's continued attestation
under SOC 2 / ISO 27001 (CC7.1, A.16.1.2 incident response, A.12.6.1
technical vulnerability management). Please route to the compliance team
for the affected customer. This is NOT a public dump — see CSAF advisory
feed at https://saviourr.org/csaf/ for the structured machine-readable
record."""

if __name__ == "__main__":
    run_email_channel("vanta", lambda r: "trust@vanta.com",
                      subject_template="DISCLOSE-MESH disclosure affecting Vanta customer — {domain}",
                      extra_body=EXTRA)
