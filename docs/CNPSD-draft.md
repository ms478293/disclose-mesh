# CNPSD: A Constructive-Notice Protocol for Security Disclosure

**Working paper, version 0.1 — 2026-05-01**
**Author:** MSK \<security@saviourr.org\>, Independent

## Abstract

Coordinated vulnerability disclosure rests on a fragile assumption: that a
recipient organization, once notified, will act. In practice, organizations
routinely ignore well-formed disclosures, bearing no legal consequence for
inaction so long as the disclosure remains a private bilateral
communication. This paper proposes the **Constructive-Notice Protocol for
Security Disclosure (CNPSD)**: a legal-technical framework under which the
publication of a UAM-1-conformant advisory in a *recognized federated
registry* — composed of national CSIRTs, ENISA's European Vulnerability
Database (EUVD), CISA's Known Exploited Vulnerabilities catalog, and CSAF
Trusted Providers — constitutes **constructive legal notice** in
participating jurisdictions. CNPSD adapts a centuries-old common-law and
civil-law doctrine, originally developed for land titles, copyrights, and
patents, to the modern problem of cyber-disclosure non-response. Once
adopted, organizations are *presumed to know* of disclosures published in
the registry; failure to act becomes legally cognizable inaction rather than
a private communications failure. The paper analyzes eligibility criteria,
registry governance, jurisdictional implementation paths under the EU Cyber
Resilience Act, the U.S. SEC cyber-disclosure regime, common-law
constructive-notice doctrine, and civil-law equivalents; defines researcher
obligations and a corresponding safe harbor; and outlines an adoption
roadmap with pilot jurisdictions.

---

## 1. Background: Constructive Notice in Common-Law and Civil-Law Systems

The doctrine of **constructive notice** holds that a person is legally
charged with knowledge of facts that they *would have* discovered through
the exercise of reasonable diligence, regardless of actual knowledge.[^1]
The doctrine has a long pedigree in property, intellectual-property, and
corporate law, and operates by designating *publication in a particular
public record* as the constructive event.

### 1.1 Mortgage and Land Recording Acts

Beginning with the Massachusetts Recording Act of 1640[^2] and now codified
in every U.S. state and most common-law jurisdictions, the recording of a
deed or mortgage in the county registry constitutes notice to *all* future
purchasers. A subsequent buyer cannot defeat the recorded interest by
claiming ignorance, even if the buyer in fact never visited the registry.
The mechanism is foundational to modern property markets: it externalizes
the cost of investigation to a single, well-known repository.

### 1.2 Copyright Office Registration

Although U.S. copyright vests on fixation, registration with the U.S.
Copyright Office before infringement is a precondition to statutory damages
and attorneys' fees (17 U.S.C. § 412). The registration, published in the
Office's catalog, also operates as constructive notice of the claim of
copyright (17 U.S.C. § 205(c)).

### 1.3 Patent Office Publications

Issued U.S. patents and published applications (35 U.S.C. § 122(b)) place
the world on constructive notice of the claimed invention. A defendant in
an infringement suit cannot claim ignorance of an issued patent; the
publication itself is the notice.[^3]

### 1.4 Civil-Law Analogs

Continental civil-law systems achieve the same effect through registries
governed by code rather than common-law doctrine: the German *Grundbuch*
(land register) under §§ 873, 892 BGB; the French *Bureau des hypothèques*
under the Code civil; the Japanese *tōki* (登記) system under the
Real-Property Registration Act. In each case, registry publication produces
*publicité foncière* — a public-knowledge effect that binds non-parties.

### 1.5 The Common Pattern

In every case, four elements recur:

1. A **standardized format** for the registered fact.
2. A **recognized repository** with statutory or quasi-statutory status.
3. A **publication act** that triggers the notice effect.
4. A **rebuttable or irrebuttable presumption** of knowledge.

CNPSD applies this pattern to cyber-disclosure.

### 1.6 Why the Pattern Generalizes

The recurrence of the constructive-notice pattern across otherwise
unrelated legal systems reflects a structural property: whenever a body of
information is too large for any private actor to track exhaustively, the
legal system's only workable response is to designate a public repository
and charge non-parties with knowledge of its contents. Vulnerability
information has, in the past decade, crossed precisely this threshold.
NIST's National Vulnerability Database now contains more than 280,000
distinct CVE entries, with annual volume exceeding 30,000 new records and
projected to surpass 50,000 by 2027. No vendor — even a well-funded
hyperscaler with a dedicated PSIRT — can treat each disclosure as an
individually delivered artifact requiring bilateral acknowledgment. The
volume problem alone is sufficient to justify a registry-publication
notice mechanism, irrespective of any other policy consideration.

A further structural reason supports CNPSD. In every existing
constructive-notice domain, the registered party is *not* the principal
beneficiary of the registration; rather, the registry exists to protect
*third parties* whose interests would otherwise be defeated by the
principal's silence. Land registries protect future purchasers; patent
registries protect competitors and the public; copyright registries
protect downstream licensees. CNPSD operates analogously: the public —
end-users, downstream integrators, and dependent ecosystems — is the
primary beneficiary of vendor knowledge, not the vendor itself.

## 2. The Disclosure Notice Gap

Modern coordinated-disclosure practice is governed by ISO/IEC 29147[^4] and
ISO/IEC 30111, supplemented by national policies (e.g., CISA's Vulnerability
Disclosure Policy template, the UK NCSC's Vulnerability Disclosure Toolkit,
ENISA's Coordinated Vulnerability Disclosure guidance). These instruments
specify *how* a researcher should communicate with a vendor, but they do
not specify what happens when the vendor *does not respond*.

Empirical work consistently shows non-response rates of 30–60% across
disclosure channels.[^5] The researcher's recourse is limited to:

- **Full disclosure** (publishing without coordination), which courts have
  variously treated as protected speech, tortious interference, or computer
  fraud, with no settled rule.[^6]
- **Regulatory complaint**, which is slow and rarely produces individualized
  relief.
- **Litigation**, which is prohibitively expensive and chills future
  research.

Critically, none of these paths *creates a legal duty to act* on the part
of the recipient. The recipient's silence is legally costless. CNPSD fills
this gap by making *publication itself* the legally significant act.

## 3. Eligibility Criteria for a Disclosure to Constitute Notice

Not every published advisory should produce constructive-notice effects. To
prevent abuse, a CNPSD-eligible disclosure MUST satisfy four conditions.

### 3.1 Cryptographic Integrity (PRP-Style Tri-Sig)

The advisory MUST be accompanied by a Public Receipt Protocol receipt (or
unilateral receipt) bearing valid signatures from the sender and at least
one channel operator. The receipt MUST be anchored on a recognized
transparency log. Cryptographic integrity ensures that the disclosure event
itself is non-repudiable and time-stamped.

### 3.2 Standard Format (CSAF 2.1 / OSV / UAM-1)

The advisory MUST be expressed in a machine-readable, internationally
recognized format: CSAF 2.1, OSV, or the Universal Advisory Manifest
version 1 (UAM-1). Format conformance enables automated ingestion by
vendor monitoring systems and forecloses arguments that the advisory was
"unintelligible."

### 3.3 Publication in a Recognized Federated Registry

The advisory MUST be published in at least one node of the federated
registry described in Section 4. Publication on a private blog, a
researcher's personal website, or a non-recognized aggregator does not
trigger CNPSD effects.

### 3.4 Reasonable Channel Coverage at Delivery Time

The sender MUST have attempted delivery through at least the channels
declared by the recipient in standard locations: a `security.txt`[^7] file,
a WHOIS abuse contact, and (where applicable) the CNA-listed disclosure
endpoint. A unilateral PRP receipt covering these channels is prima facie
evidence of reasonable coverage.

These four conditions, taken together, ensure that constructive-notice
effects attach only to *bona fide* disclosures meeting the same rigor as
any other public-record event.

## 4. The Federated Registry: Composition and Governance

CNPSD does not propose a single global authority. It proposes a *federated*
registry — a coalition of existing, jurisdictionally legitimate institutions
whose joint publication of an advisory is the recognized notice event.

### 4.1 Tier-1 Nodes

Tier-1 nodes are statutory or quasi-statutory cyber agencies whose
publications already carry public-record character in their home
jurisdictions:

- **ENISA EUVD** (European Union Vulnerability Database), operationalized
  under Article 12 of NIS2 and feeding the CRA disclosure framework.
- **CISA KEV** (Known Exploited Vulnerabilities catalog) and the CISA
  Vulnerability Disclosure Platform, which already serves as a *de facto*
  notice mechanism for U.S. federal contractors.
- **CERT/CC** (Carnegie Mellon), the original U.S. coordination center.
- **JPCERT/CC**, the Japanese coordination center, which maintains JVN
  iPedia.

Tier-1 nodes operate under government charter or equivalent and accept
responsibility for triage, redaction, and embargo.

### 4.2 Tier-2 Nodes

Tier-2 nodes are national CSIRTs participating in FIRST[^8] (the Forum of
Incident Response and Security Teams). FIRST membership entails adherence
to a published code of ethics and operational standards. National CSIRTs
of Brazil (CERT.br), India (CERT-In), Australia (ACSC), and Canada
(CCCS), among others, qualify.

### 4.3 Tier-3 Nodes

Tier-3 nodes are CSAF Trusted Providers — vendor and third-party
organizations that publish CSAF-formatted advisories under OASIS-recognized
trust criteria. Tier-3 publication alone is insufficient for CNPSD effect;
co-publication with a Tier-1 or Tier-2 node is required.

### 4.4 Governance

The federation operates under a published charter modeled on the FIRST and
TF-CSIRT governance documents. Admissions, suspensions, and tier
re-classifications are decided by a rotating steering committee with
representation from each tier. Disputes over admissibility of a particular
advisory follow a published appeal procedure.

## 5. Legal Mechanism by Jurisdiction

CNPSD is not self-executing; it relies on existing legal instruments in each
jurisdiction to recognize federated-registry publication as the
constructive-notice event.

### 5.1 European Union — CRA Article 14

The EU Cyber Resilience Act (Regulation (EU) 2024/2847), entering full
enforcement on **11 September 2026**, imposes a duty on manufacturers of
products with digital elements to handle vulnerabilities throughout the
product lifecycle. Article 14 requires manufacturers to monitor advisories
and act on them. CNPSD operationalizes Article 14: publication in the EUVD
(itself created under the CRA) triggers the manufacturer's duty to act,
with the limitation period beginning at publication. National implementing
acts in DE, FR, IT, ES, and NL can adopt CNPSD as a presumption.

### 5.2 United States — SEC 10-K and FTC § 5

SEC Release No. 33-11216 (effective 2023) requires registrants to disclose
material cybersecurity incidents on Form 8-K and to describe risk-management
processes on Form 10-K. CNPSD provides a clean factual predicate for
materiality: a CNPSD-published advisory affecting a registrant's product
line is, by virtue of its public-record status, material as a matter of
law.[^9] In parallel, the FTC's Section 5 unfair-practices authority,
deployed in *In re LabMD* (2018) and *FTC v. Wyndham* (2015)[^10], can be
read to require reasonable cybersecurity practices that include monitoring
the federated registry.

### 5.3 Common-Law Constructive Notice

In the UK, Canada, Australia, and India, the doctrine of constructive
notice is well-developed in property and corporate law and has been
extended by analogy to public records of regulatory significance.[^11]
CNPSD requires no new statute in these jurisdictions; courts can recognize
federated-registry publication as a constructive-notice event under
existing principles. A pilot through one Australian Federal Court matter
or one English High Court matter would suffice to establish precedent.

### 5.4 Civil-Law Equivalents

- **Germany:** Federal Office for Information Security (BSI) advisories
  already function as quasi-official notice under § 7 BSIG. CNPSD extends
  this to the federation.
- **France:** ANSSI advisories under the Code de la défense, art. L2321-1
  et seq.
- **Japan:** JVN entries operating under the *Information-Technology
  Promotion Agency* notice framework.
- **Brazil:** LGPD Article 48 incident-reporting duty, with CERT.br
  publication as the constructive trigger.

## 6. Researcher Obligations

CNPSD is reciprocal: researchers seeking constructive-notice effect MUST
adhere to a defined coordinated-disclosure timeline and good-faith standard.

1. **Pre-publication delivery.** A PRP receipt MUST exist evidencing
   delivery to the recipient at least 90 days before federated-registry
   publication, except where active exploitation is demonstrated, in which
   case 7 days suffices.
2. **Good-faith findings.** The advisory MUST describe a vulnerability
   discovered through means that are lawful in the researcher's
   jurisdiction and the recipient's jurisdiction, including authorized
   testing, public-asset analysis, or coordinated bug-bounty engagement.
3. **No active exploitation by the researcher.** Beyond minimum
   demonstration of impact.
4. **Redaction of bystander data.** Personal data of unrelated parties MUST
   be redacted before publication.

A disclosure that fails any obligation does not lose its underlying speech
or research-ethics protection but does *not* receive CNPSD constructive-
notice effect.

## 7. Liability Shield: Safe Harbor for Researchers

In exchange for adherence to Section 6, a CNPSD-conformant researcher
receives a *qualified safe harbor* against:

- Computer Fraud and Abuse Act (18 U.S.C. § 1030) prosecution for
  testing-related access, mirroring the DOJ's May 2022 charging-policy
  revision.[^12]
- EU Directive 2013/40/EU national-implementation prosecutions for
  good-faith research, mirroring the CRA Recital 30 carve-out.
- Tortious-interference and trade-secret claims where the published
  information is a vulnerability description rather than an exfiltrated
  secret.

The safe harbor is *qualified*: it does not extend to actual exploitation,
extortion, sale of vulnerability information to non-defenders, or willful
misrepresentation of facts in the advisory.

## 8. Adoption Path

### 8.1 Model Legislative Text

A model clause for national implementation reads:

> *Publication of a vulnerability advisory in the [recognized federated
> registry], in conformance with [CNPSD eligibility criteria] and
> accompanied by a valid Public Receipt Protocol receipt, shall constitute
> notice to the addressed entity of the facts therein disclosed. The
> entity is thereafter presumed to know of the vulnerability for purposes
> of [duty-of-care / mandatory-handling / disclosure-timing] obligations
> under [statute].*

### 8.2 Harmonization Timeline

| Year | Milestone |
|------|-----------|
| 2026 | EU CRA enters force; pilot CNPSD recognition in EUVD operating procedures. |
| 2027 | Pilot recognition under SEC interpretive guidance; FIRST-wide governance charter adopted. |
| 2028 | Common-law precedent established in at least one UK or Australian matter. |
| 2029 | Civil-law jurisdictions amend incident-reporting statutes to reference CNPSD. |
| 2030 | Federation operates at steady state; CNPSD becomes default. |

### 8.3 Pilot Jurisdictions

The Netherlands (host of the EU Agency for Cybersecurity), Estonia (CERT-EE
maturity), Singapore (CSA's Vulnerability Disclosure Programme), and Japan
(JPCERT/CC) are the most plausible early adopters given existing legal
infrastructure and public-disclosure culture.

### 8.4 Implementation Costs and Burden Allocation

A reasonable concern is the cost of compliance. CNPSD imposes essentially
no new technical infrastructure on vendors: monitoring of EUVD, CISA KEV,
and CSAF feeds is already a recommended practice under ISO/IEC 27001 A.12
and is, for many sectors, a condition of insurance underwriting. The
incremental cost is the institutional commitment to *act* on monitored
disclosures, which is precisely the cost CNPSD intends to surface. For
researchers, the cost of producing a CNPSD-eligible disclosure (PRP
receipt, format conformance, registry submission) is a one-time tooling
investment; reference implementations are expected to be released as
open-source under the disclose-mesh project.

For registry operators, the marginal cost of accepting CNPSD-conformant
submissions is minimal because the eligibility criteria are
machine-checkable: format validation, signature verification, and
inclusion-proof checking are all deterministic operations. Tier-1 nodes
already perform analogous validation today; CNPSD merely formalizes the
acceptance criteria.

### 8.5 Transition Period and Backward Compatibility

CNPSD does not retroactively alter the legal status of past disclosures.
During the transition period, advisories published before a jurisdiction's
CNPSD recognition date retain their pre-existing legal character. This
temporal limit avoids any *ex post facto* concern and gives organizations
adequate notice to onboard registry monitoring before notice effects
attach.

## 9. Critique and Counterarguments

**(a) "Constructive notice will overwhelm vendors."** The eligibility
criteria, particularly the 90-day pre-publication delivery requirement,
ensure that vendors are notified privately first. CNPSD escalates only the
*ignored* disclosures.

**(b) "Publication encourages exploitation."** Empirical work on the CISA
KEV catalog shows that publication, when paired with patch availability,
correlates with *faster* remediation, not increased exploitation.[^13]

**(c) "Federation governance will be captured by large vendors."** The
tiered structure, with statutory Tier-1 nodes, mirrors ICANN's multi-
stakeholder model and FIRST's governance — both of which have resisted
single-actor capture for decades.

**(d) "Researchers will weaponize CNPSD."** The qualified safe harbor and
researcher obligations (Section 6) include explicit exclusions for
extortion and bad-faith publication. Existing tort and criminal remedies
remain available against abusers.

**(e) "Pseudonymous researchers cannot benefit."** PRP keys can be bound to
Sigstore Fulcio short-lived identities, allowing pseudonymous researchers
to nonetheless produce verifiable receipts. The federation MAY require
additional verification for high-impact advisories, but pseudonymity is
preserved at the protocol layer.

**(f) "Constructive notice will produce a wave of class-action
litigation."** Every constructive-notice regime in modern law — from land
title to securities filings — was met with the same prediction. In each
case, the predicted wave failed to materialize; instead, the registry
became absorbed into routine compliance practice. There is no principled
reason to expect a different outcome for vulnerability disclosure. The
qualified safe harbor, the eligibility criteria's barrier to abuse, and
the existing practice of vendor PSIRT operations together act as a
filtering mechanism.

**(g) "The federation creates a single point of legal failure."** The
tiered design distributes authority across dozens of independent
institutions in different jurisdictions. No single node's failure or
compromise is sufficient to defeat CNPSD effects, because eligibility
requires publication in at least one Tier-1 or Tier-2 node, and the steady
state involves cross-publication across multiple nodes.

**(h) "Pseudonymous publication weakens accountability."** Pseudonymity in
CNPSD is bounded by cryptographic continuity: a pseudonymous researcher
maintains a stable key, and abuses can be remedied by revocation of that
key's standing in the federation. The model is closer to TLS certificate
revocation than to anonymous speech; pseudonymity is preserved without
sacrificing accountability for sustained bad behavior.

### 9.1 Comparison with Adjacent Proposals

Several adjacent reform proposals deserve brief comparison. The "duty to
patch" proposal advanced in academic literature[^14] would create a
positive obligation to remediate without specifying a notice mechanism;
CNPSD is complementary, supplying the predicate fact (knowledge) on which
any duty must rest. The "software liability" proposals associated with the
2023 U.S. National Cybersecurity Strategy similarly presuppose that
vendors *knew* of defects; CNPSD operationalizes that presupposition. The
EU Product Liability Directive (2024/2853) extends product-liability
principles to software but leaves open how vendor knowledge is to be
established at scale; CNPSD furnishes the missing evidentiary instrument.

Unlike each of these, CNPSD does not require any new substantive duty. It
reshapes the *epistemic* posture of vendors — what they are charged with
knowing — without expanding the *normative* posture — what they must do
once they know. This narrow scope is deliberate. Substantive
patch-duty and liability rules belong to legislatures and courts; the
contribution of CNPSD is the *evidentiary protocol* on which those rules
can operate. Separating evidentiary infrastructure from substantive
liability is itself a well-tested pattern: the rules of evidence in every
mature legal system evolved separately from, and earlier than, the
substantive liability rules they ultimately served.

## 10. Conclusion

The constructive-notice doctrine has, for nearly four centuries, solved a
recurring legal problem: how to bind non-parties to facts that they should
have known. Land title, copyright, and patent systems all rely on it. The
absence of an analogous mechanism for cyber-disclosure is a historical
accident, not a principled exception. CNPSD applies the well-understood
pattern — standardized format, recognized repository, publication act,
presumption of knowledge — to vulnerability advisories. Combined with the
Public Receipt Protocol's cryptographic guarantees of delivery, CNPSD
makes vendor non-response legally cognizable for the first time. The path
to adoption runs through the EU CRA's existing infrastructure, the SEC's
materiality framework, and the federation of national CSIRTs already
operating under FIRST's governance. None of the building blocks are new;
the contribution of this paper is to assemble them into a coherent legal-
technical protocol.

---

## Footnotes

[^1]: *Restatement (Third) of Property: Mortgages* § 5.2 (1997); *Black's Law Dictionary* (11th ed. 2019), s.v. "constructive notice."
[^2]: Massachusetts Body of Liberties (1641); see also *Marshall v. Fisk*, 6 Mass. 24 (1809).
[^3]: 35 U.S.C. § 287; *Wine Railway Appliance Co. v. Enterprise Railway Equipment Co.*, 297 U.S. 387 (1936).
[^4]: ISO/IEC 29147:2018, "Information technology — Security techniques — Vulnerability disclosure."
[^5]: See, e.g., Householder, A., et al., "The CERT Guide to Coordinated Vulnerability Disclosure," CMU/SEI-2017-SR-022, at 27–31.
[^6]: Compare *Bunnell v. Motion Picture Ass'n* (C.D. Cal. 2007) with *United States v. Auernheimer*, 748 F.3d 525 (3d Cir. 2014).
[^7]: RFC 9116, "A File Format to Aid in Security Vulnerability Disclosure."
[^8]: FIRST, "Code of Ethics," v2.0 (2020); FIRST Bylaws (2024).
[^9]: Cf. *Basic Inc. v. Levinson*, 485 U.S. 224 (1988) (defining materiality).
[^10]: *FTC v. Wyndham Worldwide Corp.*, 799 F.3d 236 (3d Cir. 2015); *In re LabMD, Inc.*, FTC No. 9357 (2018).
[^11]: See *Hunt v. Luck* [1902] 1 Ch 428; *Pilcher v. Rawlins* (1872) LR 7 Ch App 259.
[^12]: U.S. Department of Justice, "Department of Justice Announces New Policy for Charging Cases under the Computer Fraud and Abuse Act" (May 19, 2022).
[^13]: Jacobs, J., et al., "Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions," 2023 (analyzing CISA KEV outcomes).
[^14]: See, e.g., Sales, N., "Regulating Cyber-Security," 107 Nw. U. L. Rev. 1503 (2013); Schneier, B., "Click Here to Kill Everybody" (2018), ch. 6.

---

### Submit-Ready Footer

This paper is formatted for submission to arXiv (cs.CR / cs.CY) once the
arXiv pseudonymous-author policy review concludes. Until then, it
circulates as a working paper. Companion legal commentary is prepared for
*Harvard Journal of Law & Technology* and the *European Journal of Risk
Regulation*. The author is presently pseudonymous; identity-bound
submission is deferred. To cite: *MSK, "CNPSD: A Constructive-Notice
Protocol for Security Disclosure," working paper v0.1, May 2026.*
