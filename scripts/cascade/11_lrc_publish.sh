#!/usr/bin/env bash
# LLM-RAG-Carrier publish stack. Produces same-week visibility on Perplexity
# (24–48h), ChatGPT Search (3–7d), Claude Search.
# Stack: arXiv cs.CR + Zenodo DOI + GitHub repo + Mastodon + Wikipedia stub +
# schema.org SecurityAdvisory JSON-LD.
set -euo pipefail
ROOT=~/disclose-mesh
M=$ROOT/manifest/uam-1.json

[ -f "$M" ] || { echo "build manifest first"; exit 1; }
echo "## LRC publish checklist (operator-driven)"
echo
echo "- [ ] arXiv: log in, submit a 1-page note in cs.CR titled 'DISCLOSE-MESH:"
echo "       a Unified Advisory Manifest for Solo Coordinated Disclosure',"
echo "       attach manifest + bundle, ORCID-linked author."
echo "       moderation typically 24h."
echo
echo "- [ ] Zenodo: create record, ORCID-author, upload manifest+bundle,"
echo "       mint DOI, add to publication.doi in manifest, re-sign."
echo
echo "- [ ] GitHub: gh repo create disclose-mesh --public --description ..."
echo "       commit manifest/, scripts/, schemas/, RUNBOOK.md, push."
echo
echo "- [ ] Mastodon (infosec.exchange): post w/ DOI link + manifest hash."
echo
echo "- [ ] Wikipedia: prepare stub at User:<you>/sandbox first; promote only"
echo "       after >=2 mainstream tech-press citations exist."
echo
echo "- [ ] schema.org JSON-LD: deploy site/securityadvisory.jsonld via Worker"
echo "       at $ROOT/site/securityadvisory.jsonld"
