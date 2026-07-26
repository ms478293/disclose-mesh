# DISCLOSE-MESH — Documentation Index

This directory contains the foundational protocol documents and supporting
material for the DISCLOSE-MESH ecosystem: a federated, cryptographically
anchored, legally cognizable infrastructure for coordinated vulnerability
disclosure.

## Foundational Protocol Documents

| Document | File | Status | Submission target |
|----------|------|--------|-------------------|
| **PRP — Public Receipt Protocol** | [`PRP-rfc-00.md`](./PRP-rfc-00.md) / [`PRP-rfc-00.txt`](./PRP-rfc-00.txt) | Internet-Draft, v00 | IETF Datatracker (Independent Submission) |
| **CNPSD — Constructive-Notice Protocol for Security Disclosure** | [`CNPSD-draft.md`](./CNPSD-draft.md) | Working paper, v0.1 | arXiv (cs.CR / cs.CY); legal-journal companion |
| **UAM-1 — Universal Advisory Manifest** | [`draft-disclose-mesh-uam-00.md`](./draft-disclose-mesh-uam-00.md) | Internet-Draft, v00 | IETF Datatracker |

## Supporting Documents

| Document | File | Purpose |
|----------|------|---------|
| Architecture overview | [`ARCHITECTURE.md`](./ARCHITECTURE.md) | System-level design of the DISCLOSE-MESH stack. |
| Threat model | [`THREAT_MODEL.md`](./THREAT_MODEL.md) | Adversary classes, attack surfaces, mitigations. |
| Legal framework | [`LEGAL.md`](./LEGAL.md) | Per-jurisdiction legal posture, safe-harbor analysis. |

## How the Pieces Compose

```
                +--------------------+
                |     UAM-1          |   advisory format & identifier
                +---------+----------+
                          |
                          v
                +--------------------+
                |       PRP          |   tri-party receipt + transparency log
                +---------+----------+
                          |
                          v
                +--------------------+
                |      CNPSD         |   constructive legal notice
                +--------------------+
```

UAM-1 defines *what* is disclosed. PRP defines *how delivery is proved*.
CNPSD defines *what publication legally means*. Together they convert
private disclosure correspondence into public-record-quality artifacts
with cognizable legal effect.

## Author and Status

All documents are authored by **MSK \<security@saviourr.org\>** under
pseudonymous attribution. Identity-bound submission to IETF and arXiv is
deferred until each venue's pseudonymous-author policy review concludes.
Drafts circulate as community proposals in the interim.

## Citation

- *MSK, "Public Receipt Protocol", draft-msk-prp-00, May 2026.*
- *MSK, "CNPSD: A Constructive-Notice Protocol for Security Disclosure",
  working paper v0.1, May 2026.*
- *MSK, "Universal Advisory Manifest v1", draft-disclose-mesh-uam-00.*

## License

Documents are released under the IETF Trust Legal Provisions (for IETF
drafts) and CC-BY 4.0 (for the working paper). Reference implementations,
when published, will be released under Apache-2.0.
