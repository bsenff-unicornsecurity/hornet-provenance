# Why HORNET CPL

HORNET CPL is a format for signing and chaining provenance receipts about AI
work: who or what produced a result, with which inputs, through which tools
and models, and what has changed since. This document is the public 'why
should anyone care': the problem, who gets what, and what the format
deliberately does not claim.

## The problem

Most AI work today is invisible at the moment it matters. A research agent
composes a report; a code agent submits a patch; a triage model recommends a
disposition. The output moves on — into a PDF, a pull request, a ticket, a
customer's inbox — while the record of how it got there stays behind: in a
vendor log store, an observability dashboard, or a chat transcript that
nobody outside the organisation can read.

When the question that actually matters lands — weeks later, from an
auditor, a customer, or a regulator — why was this output produced the way
it was, from which inputs, and has anything changed since? — the answer
depends on services that may no longer be under your control, or whose data
has already rotated out.

The gap is not a logging gap. Teams already log. The gap is that nothing in a
log chain is both **portable** and **binding**. Existing machinery each
covers part of the answer:

- **Telemetry is unsigned and internal.** OpenTelemetry's GenAI semantic
  conventions standardise the spans and attributes for LLM operations
  ([spec](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/README.md)). That is a
  sound way to instrument a system. But the result is unsigned telemetry: it
  lives in your collector, speaks a query language, and does not travel with
  the artefact. A receiver with no access to your collector gets no evidence
  at all.
- **Media provenance is asset-centric.** C2PA binds signed manifests to the
  asset they describe — usually embedded in the media file, but the manifests
  can also be stored externally ([C2PA 2.4](https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html)
  adds embedding in unstructured text). That is a
  sound answer for a photograph. For an LLM-generated document, a code patch,
  or a decision, the artefact is text, and the evidence needs to ride
  alongside it rather than be embedded in it: a C2PA manifest describes one
  asset's history, while CPL evidence is a graph of records, each bound to its
  inputs, that rides alongside the final artefact.
- **Supply-chain provenance stops at the build.** SLSA defines levels of
  build provenance ([spec](https://slsa.dev/spec/v1.2/provenance)); in-toto
  records the steps of a pipeline ([in-toto](https://in-toto.io/)). Both
  answer *how was this binary built?* — not *how was this output produced by
  a system that read, reasoned, and acted?*
- **Provenance data models lack binding.** W3C PROV is a rigorous vocabulary
  for describing where things came from
  ([overview](https://www.w3.org/TR/prov-overview/);
  [PROV-O serialisation](https://www.w3.org/TR/prov-o/)). But a PROV
  document is not a cryptographic artefact: nothing stops its author from
  reissuing it with different contents, and there is no canonical
  serialisation a verifier recomputes.

At the same time, the regulatory environment has started to assume that such
records *can* be produced. The EU AI Act
([Regulation (EU) 2024/1689, full text](https://eur-lex.europa.eu/eli/reg/2024/1689/oj))
attaches record-keeping duties to providers of high-risk systems (Article
12), log-retention duties to deployers (Article 26), documentation
obligations to providers of general-purpose AI models (Article 53), and
transparency duties — including machine-readable marking of AI-generated
content — (Article 50). The NIST AI
Risk Management Framework
([AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)) expects
governed organisations to govern, map, measure, and manage AI risk, which
presumes recordable evidence of inputs, outputs, and decisions. ISO/IEC
42001 ([standard page](https://www.iso.org/standard/42001)) requires an
AI management system whose documented outputs are auditable. None of these
instruments prescribes a byte format; each assumes one exists.

The working thesis, in one sentence: **an AI output is now as much a
security artefact as a data artefact, and the missing primitive is a signed,
chained receipt that can travel with the output and be verified offline by
anyone who holds the key.**

## What a CPL chain is

A CPL receipt is a small JSON document describing one event: what was
produced, which inputs and tools were involved, which model or agent acted,
and the hash of the result. The receipt is canonicalised — serialised per
the JSON Canonicalization Scheme
([RFC 8785](https://datatracker.ietf.org/doc/html/rfc8785)) — hashed with
SHA-256 ([FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)),
and signed with Ed25519
([RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032)). Receipts
chain: each carries the hash of its parent, so a run becomes a verifiable
DAG, and a receiver holding the signer's public key can recompute every hash
and check every signature offline, with no server and no database call back
to the producer. The current record shape is [the JSON Schema in this
repository](../schemas/cpl-record.schema.json).

The substance of the format is that the signature is over canonical bytes:
re-serialisation cannot change what is signed. The same event, re-serialised
in any order, verifies identically. That is portability plus binding, with
no runtime dependency on the producer.

## Who gets what

### (a) Teams shipping agentic systems

**Who asks.** The platform or product team running agents in production, and
the application teams building on top of them.

**What they do today.** They have traces, logs, and dashboards. When
something goes wrong, engineers reconstruct the story by hand, joining
dashboards and log stores. When a customer or auditor asks for proof of how
an output was produced, the team produces a PDF export of a trace — or says
they cannot.

**Why that fails.** A trace is unsigned, internal, and not tied to the
artefact. The moment the artefact leaves the organisation — into a partner's
mailbox, a regulator's file, a customer's system — the evidence is stranded
at home. A dashboard export is also a mutable document: it can be
regenerated, edited, or lost, and its authenticity rests on who you trust to
have shown it to you.

**What a CPL chain gives them.** One signed, chained receipt per event. The
artefact carries (or references) its chain; a verifier checks it with a
public key, offline, with no call to the producer. Because the chain is
data, audit becomes a query rather than archaeology: every receipt that used
model X with tool Y in the last 30 days. Verification adds no runtime
dependency to the receiving side; signing can happen out-of-band.

### (b) Governance, risk, and compliance functions

**Who asks.** The chief risk or compliance officer in an organisation that
deploys AI — often in high-risk use cases — and the internal or external
auditors assessing against ISO/IEC 42001 or the NIST AI RMF.

**What they do today.** They maintain policies, checklists, and evidence
files. Evidence is gathered ad hoc: a screenshot of a dashboard, a log
export, a memo from engineering. Mapping that evidence to a specific
obligation is manual work done at audit time.

**Why that fails.** The evidentiary value of a log export is that someone
showed it to you. The log could have been edited after the fact; retention
and access are organisational properties, not cryptographic ones. When the
duty is specific — record-keeping under
[Article 12](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) of the EU AI
Act, machine-readable marking of AI-generated content under Article 50, the
measure and govern functions of the
[NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), or
the audit requirements of
[ISO/IEC 42001](https://www.iso.org/standard/42001) — a screenshot is a
poor unit of evidence: it is not independently checkable, and it decays.

**What a CPL chain gives them.** Each receipt is a unit of evidence: signed,
hash-chained, and dated, where the date is the signer's claim; trusted time
requires the optional RFC 3161 time-stamp token, which a relying party must
require by its own policy, and which can be stripped from a record without
detection. A chain over a period is a tamper-evident record. Revocation in
v0.2 is performed by removing a key from the verifier's key file; after
removal, every record under that key, including legitimate history, fails
verification, so key retirement and compromise planning is a deployment
concern the format leaves to the operator. The
chain *supports evidence for* the
record-keeping and transparency duties above. It does not perform the
compliance mapping, and it does not claim to; it supplies the auditable unit
that the mapping is made of. The mapping from a specific duty to a specific CPL
evidence unit is maintained separately in [CLAIMS.md](CLAIMS.md) and
is subject to review by counsel; it is not a conformity assessment, and the
chain itself only supports evidence for the duty.

### (c) Software supply chains with AI authors

**Who asks.** Maintainers and security teams of software that now receives
AI-authored contributions, and engineering organisations that build with AI
in their CI.

**What they do today.** SLSA and in-toto attest the build:
[SLSA levels](https://slsa.dev/spec/v1.2/provenance) and
[in-toto statements](https://in-toto.io/) answer *how was this binary
built?* AI tooling is added on top of that, but its decisions — which
inputs were read, which prompt context was used, which model version was
called — sit in the tool's own logs.

**Why that fails.** The supply-chain model assumes a human or a CI system is
the author. An AI author breaks that model: the 'who' is a model invocation,
and the provenance of the *decision* — not the build — is what a maintainer
actually wants. in-toto statements describe steps; they do not capture the
semantic provenance of generation. A maintainer cannot, from the repository
alone, distinguish an agent's work from a human's.

**What a CPL chain gives them.** The AI author — operated under an
organisation's key — emits a receipt for what it produced; the maintainer
verifies it the same way they verify any build attestation: signature and
chain, offline. Build attestation says *how was it built*; a CPL receipt
says *how was the content produced*. Together they form a complete
provenance record for AI-authored software, with no new trust assumptions
beyond the keys already in use.

### (d) Cross-organisation trust

**Who asks.** An organisation that receives an AI-generated artefact from a
partner or vendor — a report, a dataset, a model output, a compliance
document — and wants to verify its provenance without trusting the partner's
infrastructure.

**What they do today.** They ask for an attestation, a letter signed by a
CTO. Or they trust the relationship. There is no standard evidence packet,
and every partner invents a different one.

**Why that fails.** A letter is not binding. There is no shared key, no
standard format, and no checkable link between the artefact and the claim.
Trust rests entirely on the relationship, and it cannot extend to a new
counterparty without a new relationship.

**What a CPL chain gives them.** The partner publishes a public key — a key
is enough; there is no CA and no PKI to stand up — and you verify the chain
of receipts over the artefact with a standard verifier. The key-file
distribution channel and ordering in time are deployment concerns: the key
must reach you through a channel authenticated independently of the bundle,
and a deployment may anchor keys and records in a transparency log (for
example the Sigstore model, in which short-lived certificates and a public
log replace a distributed key file), which the format does not prescribe.
[W3C PROV](https://www.w3.org/TR/prov-overview/) supplies the shared
language for what provenance even means; CPL supplies the binding. Trust is
anchored in the partner's key — the same trust you already place in their
signature on a contract — but it is now checkable against bytes. For
high-value handoffs, an optional [RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161)
time-stamp token, carried in `integrity.signature.timestamp_token`
([PEL section 7](specs/PEL.md#7-trusted-timestamps)), adds a trusted time
from a time-stamping authority.

## What CPL is not

**Not a watermark or an embedded manifest.** C2PA usually embeds a manifest
in the asset (external manifests are also defined); CPL is a side-car receipt
that rides alongside the artefact, and nothing in the format requires the
artefact to be modified. If you need verifiable metadata embedded in a media
file, that is a different tool.

**Not a qualified electronic signature or seal.** eIDAS
([Regulation (EU) 910/2014, full text](https://eur-lex.europa.eu/eli/reg/2014/910/oj))
defines qualified electronic signatures and qualified electronic seals
against qualified certificates and trust lists. A CPL signature is an
Ed25519 signature over a canonical receipt. Whether a particular deployment's
signing qualifies under eIDAS is a legal and infrastructure question about
that deployment; it is not a property of the format, and the format does not
claim it.

**Does not prove that a model actually ran.** A receipt attests that a
trusted signer says the producer generated the output. The signer and the
producer may be different entities — that is deliberate: the key belongs to
a trusted operator, and the claim is that this operator attests. A
signature cannot prove execution; it proves attestation. Claims about the
execution environment are separate claims, made by separate signers, with
separate evidence.

**`signed_at` is not a trusted timestamp.** It is the signer's claim about
time, on the signer's clock. The base format has no trusted time source.
Where trusted time matters, the optional
[RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161) time-stamp
token, carried in `integrity.signature.timestamp_token`
([PEL section 7](specs/PEL.md#7-trusted-timestamps)), is where the trust in
time comes from — and only when that token is present.

These non-claims are deliberate, and they are published alongside the
claims, so that a reader never has to guess what the format will not
answer. The published statements of the format use 'supports evidence for'
as their strongest claim language.
