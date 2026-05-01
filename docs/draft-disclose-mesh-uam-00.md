---
title: "UAM-1: Unified Advisory Manifest for Coordinated Security Disclosure"
abbrev: UAM-1
docname: draft-disclose-mesh-uam-00
category: info
date: 2026
ipr: trust200902
area: Security
workgroup: Independent Submission
keyword: [security, disclosure, vulnerability, csaf, osv, vex, sigstore]

stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
  -
    ins: M. Operator
    name: Mesh Operator
    organization: DISCLOSE-MESH
    email: security@disclose-mesh.example

informative:
  RFC9116:
  RFC8657:
  RFC8460:
  CSAF21:
    title: Common Security Advisory Framework 2.1
    target: https://docs.oasis-open.org/csaf/csaf/v2.1/csaf-v2.1.html
  OSV:
    title: Open Source Vulnerability Format
    target: https://ossf.github.io/osv-schema/
  OPENVEX:
    title: OpenVEX Specification
    target: https://github.com/openvex/spec
  SIGSTORE:
    title: Sigstore — Software signing for everybody
    target: https://www.sigstore.dev/
  REKOR:
    title: Rekor Transparency Log
    target: https://docs.sigstore.dev/logging/overview/
  A2A:
    title: Agent-to-Agent Protocol
    target: https://a2a-protocol.org/

--- abstract

This document defines UAM-1, a Unified Advisory Manifest format for
coordinated vulnerability disclosure that simultaneously validates against
six widely-deployed advisory schemas. A single signed manifest serves as
the primary artifact across OSV, CSAF 2.1, OpenVEX, the A2A agent-card
extension, the Sigstore Rekor transparency log, and persistent-identifier
registries such as Zenodo DOI. Combined with a two-stage manual release
gate, UAM-1 enables solo independent researchers to coordinate disclosure
at scale while preserving researcher attribution and per-recipient
exclusivity.

--- middle

# Introduction

Security disclosure at scale faces a fragmentation problem: each
downstream consumer of vulnerability data ingests a different schema.
A solo researcher reaching engineering teams via OSV / Dependabot,
SOCs via CSAF aggregators, supply-chain scanners via OpenVEX, AI agents
via the A2A protocol, and persistent-identifier consumers via Zenodo or
ORCID must construct and sign distinct artifacts for each pipeline.

UAM-1 unifies these pipelines into a single canonical artifact whose
content fields are a strict superset of those required by each downstream
schema, allowing a single signed manifest to be ingested natively by
every consumer.

# Conventions

The key words "MUST", "SHOULD", "MAY" are to be interpreted as in BCP 14.

# Manifest structure

The UAM-1 manifest is a JSON document with the following top-level keys:

- `manifest_id`: SHA-256 hash of the canonicalized manifest body, prefixed
  with `sha256:`.
- `schema_version`: the literal string `uam-1`.
- `issued_at`: RFC 3339 timestamp.
- `researcher`: object containing the researcher's public identity:
  name, ORCID, PGP fingerprint, Sigstore OIDC issuer, optional
  researcher_domain.
- `publication`: object containing optional pointers to public-record
  artifacts: DOI, Zenodo record URL, arXiv ID, GitHub repo URL, Rekor
  log index, OpenTimestamps proof.
- `advisory`: object describing the finding class, severity, CVSS,
  CWE, disclosure_policy, and a passive/active observation flag.
- `delivery`: object specifying site_base, verification_method, and
  release_gate; release_gate MUST be set to `post-verification-only`
  for UAM-1 conformant publication.
- `schemas_attested`: object asserting which downstream schemas the
  manifest is structured to validate against.
- `signatures`: object containing the Sigstore bundle and optionally a
  PGP-armored signature.

# Two-stage release gate

A UAM-1 publication MUST NOT auto-release per-target findings. The
release sequence is:

1. The target proves control of the affected domain by publishing a
   DNS TXT record at `_disclose-mesh.<domain>` with a token-derived
   challenge value.
2. A senior contact at the affected organization (CISO, CTO, or
   owner-of-record) sends mail to the researcher's `security@` address
   from a domain-bound mailbox referencing the per-target token.
3. The researcher's release infrastructure verifies both gates and
   releases the PGP-encrypted finding artifact.

# Verification

A UAM-1 manifest is verified by:

1. Verifying the Sigstore inclusion proof against the Rekor transparency
   log.
2. Comparing the Sigstore identity OIDC certificate's email field to
   the manifest's `researcher` block.
3. Comparing the manifest's PGP fingerprint to the published key on the
   researcher_domain at `/.well-known/openpgpkey/researcher.asc`.
4. If `publication.doi` is present, verifying the DOI resolves to a
   Zenodo or equivalent record whose author identity matches the
   manifest's ORCID.

# Privacy

UAM-1 publications MUST NOT enumerate affected targets. Per-target
identifiers, when published in companion feed artifacts, MUST be hashed
(SHA-256 of the lowercased apex domain) so that the affected-population
list is not derivable from public artifacts.

# IANA Considerations

This document has no IANA actions.

# Security Considerations

See accompanying threat model document. The manifest itself contains
no findings and no plaintext target list; release of finding content is
gated behind the two-stage manual gate described in Section 3.

--- back

# Acknowledgments

DISCLOSE-MESH project contributors.
