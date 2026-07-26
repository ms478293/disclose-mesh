---
title: "Public Receipt Protocol (PRP)"
abbrev: PRP
docname: draft-msk-prp-00
category: std
ipr: trust200902
area: Security
workgroup: Independent Submission
keyword:
  - disclosure
  - transparency
  - receipt
  - sigstore
  - rekor
author:
  -
    ins: M. S. K.
    name: MSK
    organization: Independent
    email: security@saviourr.org
date: 2026-05-01
---

# Public Receipt Protocol (PRP)

**Internet-Draft** — `draft-msk-prp-00`
**Intended status:** Standards Track
**Expires:** 2026-11-01
**Author:** MSK \<security@saviourr.org\>, Independent

## Abstract

This document specifies the Public Receipt Protocol (PRP), a tri-party signed
receipt mechanism for security-disclosure delivery, anchored on a public
transparency log such as Sigstore Rekor v2[^rekor]. PRP makes plausible denial
of receipt mathematically infeasible by binding the sender, the delivery
channel, and the recipient to a single cryptographic artifact whose existence
is publicly auditable. PRP is transport-agnostic and provides bindings for
electronic mail, HTTP scan logs, DNS-anchored advisories, the Internet Routing
Registry (IRR), PeeringDB, OSV[^osv], CSAF 2.1[^csaf], and security-rating
portals.

## Status of This Memo

This Internet-Draft is submitted in full conformance with the provisions of
BCP 78 and BCP 79. Internet-Drafts are working documents of the Internet
Engineering Task Force (IETF). Note that other groups may also distribute
working documents as Internet-Drafts. The list of current Internet-Drafts is
at <https://datatracker.ietf.org/drafts/current/>.

Internet-Drafts are draft documents valid for a maximum of six months and may
be updated, replaced, or obsoleted by other documents at any time. It is
inappropriate to use Internet-Drafts as reference material or to cite them
other than as "work in progress."

## Copyright Notice

Copyright (c) 2026 IETF Trust and the persons identified as the document
authors. All rights reserved.

---

## 0. Motivation and Design Philosophy

PRP is designed around a single observation: in every well-developed
public-record system — land title, securities filings, court dockets — the
mechanism that defeats plausible denial is not the *recipient's* signature
but the *channel's* signature. A deed is conclusive against a future
purchaser not because the grantor signed it but because the *registrar*
recorded it. PRP imports this design into security disclosure. The channel
operator is a neutral, named, signing party with reputational and (in many
jurisdictions) statutory accountability. By compelling the channel to sign
its own forwarding event, PRP converts every disclosure transmission into a
public-record-quality artifact, even when the recipient remains silent.

A second design observation: the artifact must be useful to non-parties.
Land registries and CT logs both succeed because *any* third party can
verify a record without privileged access. PRP receipts inherit this
property by being deterministic JSON-LD documents whose verification depends
only on public keys and a public log. A journalist, a regulator, a
litigator, or a competing vendor can all verify a PRP receipt with the same
tooling.

A third design observation: PRP must compose with, not replace, existing
identifier and format ecosystems. PRP receipts reference advisories by
identifier and hash; they neither define nor constrain the advisory format.
This separation lets PRP coexist with CSAF, OSV, UAM-1, and any future
schema.

## 1. Introduction — The Denial Problem

When a security researcher transmits a coordinated-disclosure advisory to a
target organization, the transmission record is asymmetric: the sender retains
outbound metadata (an SMTP `Message-ID`, an HTTP response, an API ticket
number), but the recipient is under no obligation to acknowledge. In practice,
recipients routinely deny receipt — claiming that the message was filtered,
discarded, lost, or addressed to a defunct mailbox — even when the channel
itself is well-known and contractually monitored (e.g., the abuse contact
listed in WHOIS, the security.txt[^sectxt] mailbox, the BitSight dispute
portal).

Denial of receipt is the principal lever by which disclosure timelines are
delayed indefinitely. It externalizes the cost of proof onto the researcher,
who must then escalate, republish, or litigate. PRP closes this gap by
producing a **tri-party signed receipt** — an artifact in which the *channel
operator itself* attests to having forwarded the advisory, alongside
signatures from the sender and the recipient. The receipt is anchored on a
public, append-only transparency log so that its existence cannot later be
repudiated.

PRP is intended to interoperate with the Universal Advisory Manifest (UAM-1)
identifier scheme but is independent of any particular advisory format.

## 2. Terminology (RFC 2119)

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 [RFC2119][^rfc2119]
[RFC8174][^rfc8174] when, and only when, they appear in all capitals.

- **Sender**: The natural or legal person who originates an advisory.
- **Recipient**: The organization to which the advisory is addressed,
  identified by a controlled domain name.
- **Channel**: The intermediary system (mail relay, scan-log endpoint, IRR
  mailbox, dispute API) through which the advisory traverses.
- **Receipt**: A signed JSON-LD object asserting that an advisory was
  transmitted from Sender to Recipient via Channel.
- **Anchor**: A transparency-log entry committing to the receipt's hash.
- **Advisory ID**: A UAM-1 manifest identifier, opaque to PRP.

## 3. Protocol Overview

A PRP exchange proceeds in five phases:

1. **Compose.** Sender constructs an unsigned receipt referencing the
   advisory by its Advisory ID and a hash of the advisory artifact.
2. **Sender-sign.** Sender signs the receipt with its long-term key.
3. **Channel-attest.** The channel operator, upon successful forwarding,
   appends a `channel_attestation` block and counter-signs.
4. **Recipient-sign.** The recipient, upon ingestion, counter-signs and
   returns the completed receipt to the sender. Failure to counter-sign within
   the configured `recipient_window` (default: 14 days) triggers a
   *unilateral receipt* path (Section 5.4).
5. **Anchor.** The fully signed receipt (or unilateral receipt) is submitted
   to a transparency log; the log inclusion proof is appended to the receipt
   and re-published.

Verification by any third party is then a stateless function of the receipt
plus a current view of the log.

## 4. Receipt Format (JSON-LD)

A PRP receipt is a JSON-LD document with `@context`
`https://prp.disclose-mesh.org/v1`. The canonical schema follows.

```json
{
  "@context": "https://prp.disclose-mesh.org/v1",
  "type": "PRPReceipt",
  "version": "0.1",
  "advisory_id": "uam:1:7f3a...c901",
  "advisory_artifact_hash": "sha256:9c1e...20b4",
  "delivery_timestamp": "2026-05-01T14:22:09Z",
  "channel_type": "smtp.ses",
  "channel_artifact_hash": "sha256:b2d4...77a1",
  "sender": {
    "pubkey": "ed25519:MCowBQYDK2VwAyEA...",
    "key_discovery": "dns:_prp.researcher.example.org",
    "signature": "ed25519:..."
  },
  "channel": {
    "operator": "ses.us-east-1.amazonaws.com",
    "attestation": {
      "message_id": "0102018f6...@us-east-1.amazonses.com",
      "smtp_response": "250 2.0.0 OK",
      "forwarded_at": "2026-05-01T14:22:11Z"
    },
    "pubkey": "ed25519:MCowBQYDK2VwAyEA...",
    "signature": "ed25519:..."
  },
  "recipient": {
    "domain": "target.example.com",
    "pubkey": "ed25519:MCowBQYDK2VwAyEA...",
    "key_discovery": "dns:_prp.target.example.com",
    "signature": "ed25519:..."
  },
  "anchor": {
    "log": "rekor.sigstore.dev",
    "log_index": 184772912,
    "inclusion_proof": "...",
    "sct": "..."
  }
}
```

Field semantics:

- `advisory_id` MUST be a UAM-1 URN or other canonical advisory identifier.
- `advisory_artifact_hash` MUST be the SHA-256 of the canonicalized advisory
  bytes as transmitted.
- `channel_artifact_hash` MUST be the SHA-256 of a channel-specific artifact
  (Section 8) sufficient to prove forwarding independently of the channel.
- All `signature` fields MUST be detached signatures over the JSON
  Canonicalization Scheme (JCS, RFC 8785[^rfc8785]) serialization of the
  receipt with all `signature` fields replaced by the empty string.

## 5. Signing Process

### 5.1 Sender Signing

The sender computes JCS over the receipt with `channel.signature`,
`recipient.signature`, and `sender.signature` set to `""`, then signs the
result with its long-term key. The sender's key MUST be discoverable through
at least one of: a `_prp.<domain>` DNS TXT record, a
`/.well-known/prp-key.asc` HTTPS resource, or a Sigstore Fulcio identity
certificate bound to the sender's verified email.

### 5.2 Channel Attestation and Signing

Upon successful forwarding, the channel operator populates
`channel.attestation` with channel-specific evidence (Section 8) and signs
over the JCS form with `recipient.signature` set to `""`. The channel's key
MUST be published at `/.well-known/prp-channel-key.asc` on the channel
operator's apex domain.

A channel MUST NOT sign a receipt for an advisory it has not forwarded; doing
so constitutes channel collusion (Section 11.2) and is grounds for log
operators to mark the channel as untrusted.

### 5.3 Recipient Signing

The recipient verifies the sender and channel signatures and, if accepted,
signs the complete receipt. The recipient's key is discovered via
`_prp.<domain>` TXT record (preferred) or BIMI VMC[^bimi]
certificate-extracted public key.

### 5.4 Unilateral Receipt

If a recipient does not return a counter-signed receipt within
`recipient_window`, the sender MAY anchor a *unilateral receipt* — a receipt
bearing only the sender and channel signatures and an explicit
`recipient_status: "non-responsive"` field. Verifiers MUST treat unilateral
receipts as proof of delivery but not of acknowledgment.

## 6. Anchoring on a Transparency Log

PRP receipts MUST be anchored on a Certificate-Transparency-style log
satisfying RFC 9162[^rfc9162]. Sigstore Rekor v2 is the reference target.
Implementations MAY anchor on multiple logs concurrently for redundancy. The
anchored object is the JCS-canonicalized receipt; the log's returned
`log_index`, `inclusion_proof`, and signed-tree-head (`sct`) are appended in
the `anchor` block and the receipt is re-published.

Once anchored, the receipt is immutable: any subsequent modification produces
a different hash and a different log entry.

## 7. Verification by Third Parties

A verifier with only the receipt and access to the transparency log performs:

1. Parse JSON-LD; verify the schema.
2. Resolve the sender, channel, and recipient public keys via their declared
   `key_discovery` URIs; verify each signature over the JCS form.
3. Verify the inclusion proof against a fresh signed-tree-head from the log.
4. (Optional) Resolve the advisory by `advisory_id` and confirm
   `advisory_artifact_hash` matches.

Any failure invalidates the receipt. A successful verification is sufficient
to establish that, at `delivery_timestamp`, the recipient's domain controlled
the signing key that acknowledged delivery of the named advisory.

## 8. Channel-Specific Bindings

This section defines `channel_type` values and the `channel_artifact_hash`
inputs for each. Additional bindings MAY be registered per Section 12.

### 8.1 Email (`smtp.ses`, `smtp.generic`)

`channel_artifact_hash` is computed over the concatenation of: the SMTP
`Message-ID`, the DKIM[^dkim] `b=` signature, and the receiving MTA's `250`
response line. SES, Postmark, and similar providers expose this through their
delivery-event APIs.

### 8.2 HTTP Scan Logs (`http.scanlog`)

For advisories embedded in scan-log fields (e.g., `User-Agent`, `Referer`)
during ethical scanning, the channel artifact is the HTTPS response capture
including the TLS-keylog-bound timestamp and the JA4 fingerprint of the
session.

### 8.3 DNS Records (`dns.txt`)

`channel_artifact_hash` is the DNSSEC RRSIG over the advisory-bearing TXT
record, witnessed by at least two independent resolvers.

### 8.4 IRR Notifications (`irr.mnt-nfy`)

For routing-related disclosures, the channel artifact is the RIPE/ARIN/APNIC
mnt-nfy email plus the RPSL object diff.

### 8.5 PeeringDB (`peeringdb.api`)

The channel artifact is the PeeringDB API response payload plus the response's
HTTPS certificate chain hash.

### 8.6 OSV (`osv.dev`)

The channel artifact is the OSV record JSON with its OSV-assigned ID.

### 8.7 CSAF 2.1 (`csaf.tp`)

The channel artifact is the CSAF Trusted Provider's signed advisory file plus
the provider-list ROLIE feed entry.

### 8.8 Security-Rating Portals (`portal.bitsight`, `portal.ss`,
`portal.upguard`)

The channel artifact is the dispute or finding-ingestion API response,
including the portal's signed receipt token where available.

## 9. Bootstrapping

A recipient announces its PRP capability and key as follows.

**DNS:** A TXT record at `_prp.<domain>` containing
`v=PRP1; k=ed25519; p=<base64-pubkey>; u=<key-rotation-url>`.

**HTTPS:** An armored public key at
`https://<domain>/.well-known/prp-key.asc`, served with
`Content-Type: application/pgp-keys` or `application/octet-stream`. The key
fingerprint MUST match the DNS record.

**BIMI fallback:** If `_prp.<domain>` is absent but a BIMI VMC is present,
verifiers MAY extract the marked public key from the VMC's `subjectPublicKey`
extension.

A recipient with no published key MAY still receive PRP-anchored unilateral
receipts; their non-response is itself recorded.

## 10. Privacy Considerations

PRP anchors metadata, not advisory contents. The advisory itself is
referenced by hash and identifier; its disclosure timing is governed by the
sender's coordinated-disclosure policy. However, PRP receipts disclose:

- The fact that *some* advisory was sent to the recipient at a given time.
- The identity of the channel operator.
- The sender's pseudonymous key (which MAY be a Sigstore Fulcio short-lived
  identity).

Senders requiring stronger anonymity SHOULD rotate keys per advisory and use
a short-lived Fulcio identity bound to a single-use email.

## 11. Security Considerations

### 11.1 Key Compromise

If a recipient's key is compromised, the attacker can produce false
acknowledgments. Mitigations: short key-rotation windows (RECOMMENDED ≤ 90
days), HSM-backed keys, and a `key-rotation-url` field that allows revocation
notices to be cross-checked.

### 11.2 Channel Collusion

A channel operator that signs forwarding attestations for messages it did not
forward subverts PRP. Mitigations: redundant channels (a sender SHOULD use
two independent channels for high-stakes disclosures), and channel-key
publication that allows third parties to monitor for anomalous signing
volume.

### 11.3 Log Unavailability or Compromise

If the transparency log goes offline or its operator misbehaves, anchoring
fails. Mitigations: anchoring on multiple logs and gossip protocols (RFC
6962-bis) ensure inclusion proofs are independently verifiable.

### 11.4 Replay

Receipts include `delivery_timestamp` and `advisory_artifact_hash`; a replay
of a receipt for a different advisory is detected by hash mismatch. Replay of
an identical receipt is harmless because the log entry is idempotent.

### 11.5 Timestamp Manipulation

The `delivery_timestamp` field is set by the sender and counter-signed by
the channel and recipient. A colluding sender-and-channel pair could record
a falsified timestamp. Mitigation: the transparency-log inclusion timestamp
provides an upper bound on the receipt's true age, and verifiers MUST
reject receipts whose `delivery_timestamp` exceeds the log inclusion
timestamp by more than a small skew (RECOMMENDED: 5 minutes).

### 11.6 Denial-of-Service Against Anchoring

An adversary that floods the transparency log with junk receipts could
delay legitimate anchoring. Mitigation: log operators SHOULD apply
proof-of-work or rate-limiting to anchoring requests, and senders SHOULD
maintain anchoring relationships with at least two independent logs.

### 11.7 Cross-Domain Recipient Confusion

A misconfigured `_prp.<domain>` record could lead a verifier to attribute a
signature to the wrong recipient. Mitigation: the recipient signature MUST
include the recipient's canonical domain in its signed payload, and
verifiers MUST confirm that the signing key resolves under the *exact*
domain named in the receipt.

## 12. IANA Considerations

This document requests IANA to:

1. Register the `application/prp-receipt+json` media type.
2. Establish the **PRP Channel Type Registry** under the
   "Specification Required" policy (RFC 8126), seeded with the values in
   Section 8.
3. Register the `_prp` underscored DNS node name.
4. Register the `/.well-known/prp-key.asc` and
   `/.well-known/prp-channel-key.asc` URIs.

## 12.1 Interoperability with UAM-1

PRP receipts reference advisories via the `advisory_id` field. When the
identifier is a UAM-1 manifest URN (prefix `uam:1:`), verifiers MAY
dereference the advisory through the UAM-1 resolution mechanism and
confirm that `advisory_artifact_hash` matches the manifest's declared
content hash. This binding ensures a receipt cannot be silently
re-attributed to a different advisory after publication.

## 12.2 Interoperability with security.txt

A recipient publishing a `security.txt` resource MAY include a
`PRP-Key:` field whose value is a URI resolving to the recipient's
PRP public key. Verifiers SHOULD treat this field as equivalent to a
`/.well-known/prp-key.asc` resource for the same domain.

## 13. References

### Normative

[^rfc2119]: Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
[^rfc8174]: Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
[^rfc8785]: Rundgren, A., et al., "JSON Canonicalization Scheme (JCS)", RFC 8785, June 2020.
[^rfc9162]: Laurie, B., et al., "Certificate Transparency Version 2.0", RFC 9162, December 2021.
[^dkim]: Crocker, D., et al., "DomainKeys Identified Mail (DKIM) Signatures", RFC 6376, September 2011.

### Informative

[^rekor]: Sigstore Project, "Rekor: Software Supply Chain Transparency Log", <https://docs.sigstore.dev/rekor/overview/>.
[^osv]: Google, "Open Source Vulnerability schema", <https://ossf.github.io/osv-schema/>.
[^csaf]: OASIS, "Common Security Advisory Framework Version 2.1", 2024.
[^sectxt]: Foudil, E. and Shafranovich, Y., "A File Format to Aid in Security Vulnerability Disclosure", RFC 9116, April 2022.
[^bimi]: AuthIndicators Working Group, "Brand Indicators for Message Identification", draft-brand-indicators-for-message-identification.

---

### Submit-Ready Footer

This draft is formatted for submission to the IETF Datatracker
(<https://datatracker.ietf.org/submit/>) as an Independent Submission. The
author is presently pseudonymous; identity-bound submission is deferred until
the IETF pseudonymous-author policy review concludes. Until then, this
document circulates as a community draft. To cite: *MSK, "Public Receipt
Protocol", draft-msk-prp-00, May 2026.*
