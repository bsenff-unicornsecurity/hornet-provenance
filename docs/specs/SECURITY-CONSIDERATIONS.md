# Security Considerations (v0.2)

Draft v0.2; this file is normative for the ten requirements it states and informative otherwise;
RFC 2119 keywords are interpreted as described in RFC 2119.

## 1. Introduction and Conventions

This document states the security properties that the guarantees of the Coordinate Provenance
Layer and the Provenance Encoding Layer rest on, and where those guarantees stop. The
specifications of the two layers, [CPL.md](./CPL.md) and [PEL.md](./PEL.md), remain the
normative home of every rule they state; this document explains the security consequences of
those rules and does not restate them. Where this document refers to a rule, it cites the
specification and section, for example "PEL section 5.2" or "CPL section 4.5".

The relying party is whoever acts on a verification report: the human or system that reads
the report of CPL section 4.6 and then grants, displays, archives or forwards the artifact,
a decision, or a claim built on it.

The terms used in this document mean the following. The verifier is the implementation that
performs the verification procedures of PEL section 5 and CPL sections 4 and 5 and produces
the report. The producer is the system named by `origin.producer_id` (CPL section 3.2),
which produced the output content. The signer is the party named by `signature.signer_id`
(CPL section 3.6), which signed the record; it may or may not be the producer (section 5 of
this document). A key file is the verifier-supplied JSON array of pinned public key entries
defined in PEL section 5.1. A bundle is the `hornet-cpl-bundle` document defined in
CPL section 5: one subject, the terminal record and its complete ancestry in topological
order, and an optional informational `keys` array.

## 2. Threat Model

### 2.1 Assets

The assets that verification protects are:

- the integrity of records and their linkage: the bytes of every record, its hashes, and the
  ancestry links of `input_refs` are unchanged from the moment they were signed;
- the attribution of each record to a signer: a record's signature is the act of a specific
  pinned key, and `key_id` and `signer_id` identify which one;
- the confidentiality of prompts and personal data: records carry hashes of prompts rather
  than the prompts themselves, and must not carry personal data in the clear (section 14);
- the availability of the verifier: verification of a legitimate bundle must terminate and
  produce a report even when the bundle is hostile (section 10).

### 2.2 Trust assumptions

Every guarantee in this document stands on the following assumptions. If one of them fails,
the guarantees fail with it.

- The key file is authentic: it is the set of keys the relying party actually intends to pin,
  delivered through a channel that is authenticated independently of the bundle
  (section 7).
- Private keys are secret: the holder of a pinned public key is the only party that can
  produce a signature verifying under it.
- SHA-256 and Ed25519 are secure: no practical collision, preimage, or forgery of the
  signatures and hashes they underpin.
- The verifier conforms to PEL section 5 and to CPL sections 4 and 5: strict parsing,
  canonicalization, hashing, signature checking, chain and bundle checks, and the error
  model exactly as specified, including fail-closed behavior on any internal error.

### 2.3 Adversaries

| Adversary | Capability | Addressed in |
|---|---|---|
| Bundle tamperer | Modifies bundle bytes, records, or ancestry links before verification. | Sections 3, 11, 12. |
| Malicious producer | Emits false or misleading records under a key it legitimately holds, or omits records. | Sections 4, 5, 6, 9, 12. |
| Key thief | Steals a private key and signs records with it, within or outside the key's validity window. | Sections 7, 8. |
| Trusted-key insider | A party the relying party pinned who signs records contrary to the relying party's intent. | Sections 5, 7, 13. |
| Curious verifier | A verifier that records, caches, or leaks the bundles and artifacts it processes. | Sections 9, 14. |
| Resource exhauster | Submits oversized, deeply nested, or cyclic bundles to slow down or crash the verifier. | Sections 10, 11. |

### 2.4 Out of scope

This document does not cover: a compromised verifier host (a verifier whose own memory or
clock is controlled by the attacker); side channels in signing implementations (timing,
power, or electromagnetic leakage of private keys); and a producer that lies when it creates
a record beyond what attribution to its signer captures (sections 4 and 5 state what a
valid chain does and does not prove in that case).

## 3. What a Valid Chain Proves

When the chain verification algorithm of CPL section 4.5 returns `valid`, the following
properties hold. The list below summarizes them; the rules themselves live in the cited
sections.

- Every record in the bundle is unchanged since it was signed by the holder of a key in the
  verifier's key file. The signature covers the record's `record_hash` and every member of
  the record except `integrity.signature.value` and `integrity.signature.timestamp_token`
  (PEL sections 3.4 and 4.3); per-record
  verification recomputes the hashes and checks the signature (PEL section 5.2).
- Every input of every record is bound by hash through `input_refs` (CPL section 3.3).
  Parent records are bound by their `record_hash`, and every non-CPL input — documents,
  user inputs, memory, tool results, artifacts, attestations — is bound by the SHA-256 hash
  of its exact bytes (PEL section 3.5).
- The ancestry in the bundle is complete and acyclic: every `cpl_record` reference resolves
  to a record present in the bundle (CPL section 4.5, steps 4 to 6), and the parent graph is
  a directed acyclic graph (CPL section 4.5, step 5).
- The terminal record's `content_hash` equals the subject content hash supplied by the
  relying party (CPL section 4.5, step 9), and, when the artifact bytes are supplied, the
  artifact bytes hash to that same value (CPL section 4.5, step 10).

Put together: the relying party holds an artifact whose bytes hash to the content of a
terminal record, whose whole ancestry is present and hash-linked, and over which a set of
pinned keys has signed.

## 4. What a Valid Chain Does Not Prove

The claims register at [CLAIMS.md](../CLAIMS.md) publishes the non-claims beside the claims.
Every item of its Non-claims list applies to a valid chain, and each is mirrored here with
its security explanation:

- A valid chain does not prove that a model actually ran. It proves only that a trusted
  signer attested to the record; the signer is not the producer (section 5 of this
  document).
- A valid chain does not prove the completeness of work done outside the recorded process.
  It covers only what is recorded.
- `signed_at` is not a trusted timestamp. Trusted time comes only from the optional RFC 3161
  time-stamp token in the `integrity.signature.timestamp_token` member (D17, as amended;
  PEL section 7; section 8 of this document), not from `signed_at` itself.
- Dictionary attacks on unsalted prompt hashes are possible (D5); the keyed hashing mode of
  D15 is the mitigation (section 9 of this document).
- CPL signatures are not eIDAS qualified electronic signatures or seals.
- CPL is not an in-content watermark.
- Nothing here is a conformity assessment. CPL supports evidence for a regulatory or
  internal obligation; it is not an assessment of the system against a standard.

A valid chain proves nothing about the accuracy of content or the honesty of a provider.
A pinned key vouching for content means only that the holder of that key signed the bytes
presented; a holder can sign anything, and a relying party should weight content on its own
merits and on out-of-band trust in the signer.

## 5. Signer Is Not Producer

The signer is not the producer.

The `signer_id` of a signature (CPL section 3.6) attests "I observed `producer_id` produce
this" (D12; PEL section 4.1). `origin.producer_id` and `origin.producer_type` (CPL section
3.2) are claims made by the signer about who or what produced the content; they are not
authenticated identities of models. A signature does not authenticate a model name: the
string `ollama:qwen3:30b` in `producer_id` means only that the signer says that model
produced the content.

Consequently, an `external_llm` record proves only what the signer observed the provider
return. The provider's own claims — its `request_id` in `context.provider_refs` (CPL
section 3.5), its model output — are content wrapped by the signer's observation, not
facts established by the signature (CPL section 4.1, rule 3).

Relying parties MUST NOT treat origin.producer_id, timestamp_utc, signed_at or recorded_at as authenticated facts.

## 6. Retroactive Records

A record whose `extensions` carry the `x-hcpl-retroactive` member (CPL sections 3.9 and 4.3)
is retroactive. Retroactive records are valid; verifiers report them distinctly in
`retroactive_records` of the verification report (CPL section 4.6) and do not hide them or
treat them as failures (CPL section 4.3).

They are nevertheless weaker evidence than live emission. A live record is signed at the
moment the work is observed; a retroactive record is reconstructed after the fact from
other evidence, for example git history or a work board. The reconstruction step is an
extra unverified link: the signer vouches for the record as reconstructed, not for the
original emission.

The marker is self-declared. Nothing in the record model can distinguish a retroactive
record from a live one except the presence of the extension; a producer that omits
`x-hcpl-retroactive` hides the retroactivity of its record, and no verifier can detect the
omission from the bytes.

Finally, `timestamp_utc` and the `recorded_at` value of the extension are claims. They are
signed, so they are stable after signing, but they are chosen by the signer (section 7 of
this document explains why signing a timestamp does not make it trusted).

## 7. Key Compromise, Rotation and Revocation

Trust in v0.2 is pinned-key trust (D4; PEL section 5.1). A `key_id` is only a lookup handle
into the verifier's key file (PEL section 4.2): it derives from the public key, it carries
no authority of its own, and trust comes exclusively from the entry existing in the key
file the verifier loads.

Key entries may carry `not_before` and `not_after` bounds (PEL section 5.1). Those bounds
constrain `signed_at`, but `signed_at` is a timestamp the key holder chooses at signing
time. A validity window therefore does not contain a stolen key: the thief of a key whose
window has closed can still sign old records, or sign new ones with an old `signed_at`,
and every record whose `signed_at` falls inside the window verifies. `key_outside_validity`
is the failure a verifier reports when a record's `signed_at` falls outside the window
(PEL section 5.2, step 11); it is a consistency check on the signer's claim, not a
protection against a thief.

Revocation in v0.2 is performed only by removing the key from the key file.

There are no CRLs, no OCSP, and no certificate chains in v0.2; certificate chains (delegated
key authority) are planned for v0.3. The consequence of removal is total: after an entry is
removed, every record signed by that key fails with `unknown_key`, including the legitimate
history that the key signed before the compromise. Recovery is to re-sign the affected
records with a new key (section 13 of this document explains why re-signing a record does
not break its children).

Verifiers MUST obtain the key file through a channel that is authenticated independently of the bundle being verified.

Key file publishers SHOULD set signer_id on every key entry.

When a private key is suspected to be compromised, the key file publisher MUST remove its entry; setting not_after is not sufficient, because signed_at is chosen by the signer.

When rotating a key that is not compromised, the key file publisher SHOULD keep the old entry with not_after set to the rotation time, so that earlier records still verify.

Rotation of an uncompromised key is routine and preserves history under the rules above.
Response to compromise is different: remove the compromised entry, generate a new key pair,
pin the new public key, and re-sign the records that need a current vouch. Records that
rely on trusted time should carry tokens obtained before the compromise (section 8), which
show that their signatures existed while the key was still sound.

## 8. Replay and Time

signed_at is not a trusted time.

It is the timestamp the signer chose at signing (PEL section 4.1), and the key validity
window only bounds it (PEL section 5.1). It can be any RFC 3339 instant the signer picks,
including an instant before the work it describes, and the verifier has no way to know.

Records and bundles carry no nonce, no audience, and no expiry. A valid record or bundle
can therefore be replayed in another context — presented to a different verifier, in a
different workflow, at a later date — and it stays valid forever, because nothing in the
record names the context in which it was meant to be used. Context is supplied by the
relying party, not by the record. `record_id` uniqueness is only checked within one bundle
(CPL section 4.5, step 3: `duplicate_record_id`); the same `record_id` can lawfully appear
in different bundles.

Trusted time (D17, as amended; PEL section 7) comes from an RFC 3161 time-stamp token from
a time-stamping authority, including eIDAS qualified trust service providers. The token is
carried in the optional member `integrity.signature.timestamp_token` (CPL section 3.6). Its
message imprint is the SHA-256 digest of the 64 raw signature bytes obtained by decoding
`value` (PEL section 7.3), so the token dates the signature; because the signature covers
`record_hash` (PEL section 4.3), it therefore also dates the signed record content. A token
shows that the signature, and so the signed content, existed no later than the token time.
It is not proof of authorship and not proof that the content is correct (PEL section 7.6).

The token is excluded from `record_hash` (PEL section 3.4) and from the signing input
(PEL section 4.3), so it can be added after signing, and it can also be stripped without
detection. Its presence, absence, or content never changes `valid`, `error_code`, or
`signed` in the verification result (PEL section 7.5), so a relying party that needs
trusted time has to require a token by its own policy (PEL section 7.6). An unsigned record
carries no token (PEL section 7.2).

A token gives an upper bound on when the signature existed, not freshness.

Relying parties that need freshness MUST obtain it outside the record, for example from their own receipt log or from a challenge they issue.

## 9. Prompt-Hash Dictionary Attacks

Records carry hashes of prompts, not the prompts. In the default mode, `input_hash` and
`system_prompt_hash` are unkeyed SHA-256 hashes of the prompt bytes (CPL section 3.4;
PEL section 3.6). An unkeyed hash of guessable text — short prompts, fixed templates,
personal data — can be recovered by hashing candidates until the digest matches (D5;
PEL section 3.6). The attacker does not need the record's other fields; the hash field is
self-contained, and a dictionary or rule-based generator over likely prompt space is enough.

The keyed mode of D15 prevents this for the prompt hashes: with `hash_alg` set to
`hmac-sha256` and a `hash_key_id` (CPL section 3.4; PEL section 3.6), the prompt hashes are
HMAC-SHA256 digests under a producer-held key that appears in no record or bundle. Without
the key, the digest is as unguessable as the key is random.

But the protection does not extend to every hash in the record. The hashes of `input_refs`
entries (PEL section 3.5) and `content_hash` (PEL section 3.2) are never keyed. So a
`user_input` reference whose bytes are the raw prompt exposes the same guessable hash: the
producer can hide the prompt from `input_hash` while a curious verifier reads it back from
`input_refs`. The mitigation is to reference a container whose bytes include a secret
random salt, so that the reference hash is over salted bytes rather than over the prompt
itself.

Producers SHOULD NOT reference low-entropy personal data directly as a non-CPL input; they SHOULD instead reference a container whose bytes include at least 32 bytes of secret random salt.

## 10. Denial of Service

The verifier is a public service in the scenarios that matter, and the bundle is
attacker-controlled. v0.2 bounds the work of verification with the limits of CPL section
4.4. The default limits max_bundle_bytes, max_records, max_record_bytes,
max_input_refs and max_nesting_depth, and the code limit_exceeded, are defined in
CPL section 4.4. CPL section 4.4 also requires a verifier to report the limits
it applied, so a hostile bundle can be told against which numbers it was checked.

The bundle size is checked before parsing: step 2 of bundle verification rejects a bundle
larger than `max_bundle_bytes` before the parser sees the bytes (CPL section 5.4). Chain
verification is iterative (CPL section 4.5): no recursion, so a chain of `max_records`
records cannot exhaust a call stack. Per-record signature verification cost is bounded by
`max_records`, because every record is verified at most once, in list order, with bounded
work per record.

JSON nesting depth is limited by max_nesting_depth (default 256, CPL section 4.4): a
document nested more deeply is rejected with limit_exceeded when it is parsed,
before canonicalization (PEL section 2.2), and a key file nested too deeply fails
with invalid_key_file, so conforming parsers and canonicalizers accept the same
documents and deep input cannot exhaust the call stack.

The key file has no size limit in v0.2. A verifier that loads an unreasonably large key file
pays the cost; section 7 states that the key file arrives through an authenticated channel,
which is the control that applies.

## 11. Canonicalization Attacks

### 11.1 Parser differentials

Two verifiers that canonicalize differently hash different bytes and disagree on the same
record. The differential classes that PEL section 2 closes are:

- duplicate object keys: a parser that resolves duplicates first-wins and one that resolves
  them last-wins produce different values; PEL section 2.2 rejects both with
  `duplicate_key` (PEL section 2.5);
- numbers that lose precision or overflow: big integers outside the signed 53-bit range,
  and non-finite tokens, are rejected with `integer_out_of_range` and `number_not_finite`
  (PEL section 2.2);
- lone surrogates in strings, which some parsers accept and others reject: rejected with
  `lone_surrogate` (PEL section 2.2);
- Unicode normalization before hashing: the canonical form is defined over the parsed
  value, and normalization is not applied (PEL sections 2.1 and 2.3);
- re-serialization through a typed model: verifiers canonicalize what was received — the
  parsed value, unknown members and `extensions` included — and a conversion through a
  typed data model, added defaults, or dropped members changes the bytes that get hashed
  (PEL section 2.3).

Content bytes are hashed exactly as received, with no normalization (PEL section 3.2). The
flip side of that rule is operational: a transport that rewrites line endings, strips a byte
order mark, or trims a trailing newline changes the bytes the verifier hashes, and artifact
binding breaks with `artifact_mismatch` or `content_hash_mismatch`.

### 11.2 Ed25519 Verification Equation and Small-Order Keys

PEL section 4.6 pins the cofactorless equation [S]B = R + [k]A, one of the two
checks that RFC 8032 section 5.1.7 permits, so every conforming verifier returns
the same result for the same signature; the cofactored check is not used.

A signature whose S is not less than L, or whose R is a non-canonical or
small-order point encoding, fails with signature_invalid (PEL section 5.2, step 12).

Loading a key file rejects a public key that is a non-canonical or small-order
point encoding with invalid_key_file (PEL section 5.1), so a small-order key,
which would let one signature verify for many messages, cannot be pinned.

A public key with a small-order component that is not itself small-order is
still accepted; the pinned equation makes all conforming verifiers agree on such
keys, and a key file publisher should pin only keys it generated or checked.

## 12. Partial-Bundle and Substitution Attacks

Each structural attack on a bundle is detected by a named check (CPL sections 4.5 and 5):

- removing an ancestor of the terminal record: `missing_ancestor` (CPL section 4.5, step 4);
- adding unrelated records to the bundle: `orphan_record` (CPL section 4.5, step 8);
- replacing a parent with a different record that keeps the same `record_id`: the child's
  `input_refs` entry no longer matches the parent's `record_hash`, which is
  `input_hash_mismatch` (CPL section 4.5, step 6), or the substituted record's own hashes
  and signature fail per-record verification (PEL section 5.2);
- duplicating a `record_id` inside the bundle: `duplicate_record_id` (CPL section 4.5,
  step 3);
- swapping the subject hash: `subject_mismatch` (CPL section 4.5, step 9);
- swapping the artifact for different bytes: `artifact_mismatch` (CPL section 4.5, step 10).

Two further rules keep the bundle itself from being a trust channel. `subject.name` is
informational only; it never affects verification (CPL section 5.1). And the optional
`keys` array of a bundle never confers trust: trust comes only from the verifier's key
file, and a bundle's keys are checked for shape but not used (CPL sections 5.1 and 5.2).

Two attacks are not detected, and a relying party must defend against them itself.
Truncation: presenting a valid bundle for an earlier, intermediate record of the real
chain, as if it were the final one, verifies successfully, because the bundle is complete
and consistent for the record it contains. Inputs that were never recorded when the record
was created are absent from `input_refs` and leave no trace: the chain is complete for
what it records, and section 4 states the limit.

Relying parties SHOULD supply the artifact bytes and SHOULD check that the terminal record is the record they expect.

## 13. Re-Signing of Parent Records

Because record_hash does not cover the signature, a parent can be re-signed by another trusted key without breaking child links.

The signature is excluded from `record_hash` (PEL section 3.4), and the signing input
excludes `integrity.signature.value` and `integrity.signature.timestamp_token`
(PEL section 4.3). A child record references its parent by `record_id` and `record_hash`
(CPL section 3.3); neither of those changes when the parent's signature changes. So the
implications follow directly.

- A child's signature vouches for the parent's `record_hash`, not for who signed the
  parent. The child proves the parent's bytes were what they were when the child was
  signed; it says nothing about the parent's signature.
- Any holder of any key in the verifier's key file can replace a parent's signature with a
  signature of their own. The resulting bundle verifies: every record is signed by a
  pinned key, and every hash still matches.
- The same record can appear with different signatures in different bundles, each valid,
  as long as each signature is over the unchanged `record_hash` by a pinned key.

Mitigations: keep only intended keys pinned in the key file (section 7); set `signer_id`
on each key entry so that a key signing as another identity is rejected with
`signer_mismatch` (PEL section 5.2, step 10); and check `key_id` and `signer_id` of every
record in the verification report (CPL section 4.6), not only the terminal record, before
attributing anything to a signer.

Relying parties that attribute a record to a party MUST base that attribution on the key_id and signer_id of that record itself, never on the signer of a descendant record.

The design also has a benefit. After a key compromise, the affected records can be re-
signed with a new key, and their descendants keep verifying without re-issuance, because
the descendants' links are to `record_hash`, which did not change. A re-signer must remove
a stale `timestamp_token`, whose imprint no longer matches the new `value` (PEL section
7.4).

## 14. Personal Data and GDPR

D16 sets the personal-data rules; they matter to any regime such as the GDPR. Records must
not carry personal data in the clear, and human `producer_id` and `signer_id` values are
pseudonymous (CPL section 3.2 requires a pseudonymous `producer_id` for a `human`
producer, and CPL section 3.6 requires a pseudonymous `signer_id` for a human signer).
This document refers to those rules; it does not restate them.

Hashes of personal data are personal data.

A hash is a deterministic function of its input. Where the input space is small or
guessable — and personal data in a professional setting usually is — the hash is
re-linkable to the person by anyone who can enumerate the candidates. Pseudonymised, not
anonymised: the hash hides the value in casual inspection, but it is a stable pointer back
to the person for anyone with the enumeration.

Crypto-shredding: destroying the HMAC key of D15 (the key named by `hash_key_id`, used in
the `hmac-sha256` mode of PEL section 3.6) makes keyed prompt hashes unlinkable. The
digests remain well-formed and the records stay immutable and verifiable; only the
connection between the digest and the underlying prompt is destroyed. Unkeyed hashes,
which section 9 of this document describes, cannot be shredded: without a secret key there
is nothing to destroy.

Records are immutable. Erasure of personal data therefore means deleting the records or
bundles that carry it, in whatever systems hold them, not editing the data in place. The
normative privacy rules live in CPL section 8; this document states the security
consequences.

Producers SHOULD use a separate HMAC key per retention scope so that crypto-shredding can be applied selectively.

CPL supports evidence for data-protection obligations — demonstrating what was recorded,
what was signed, and when a key was destroyed — and is not a legal assessment.

## 15. Chained-Only and Digest-Only Records

A record that declares the `chained-only` profile ([CPL 3.14](./CPL.md)) has no
signature, so nothing identifies who made it: anyone who can write to the producer's
record store can make a well-formed chained-only record, and a chain of them proves
only that its records are consistent with each other. What it does prove is narrower
but still useful: a chained-only record cannot be altered without changing its
`record_hash`, and once a signed record references it, the reference fixes its bytes.
A verifier SHOULD accept the profile only where an unsigned producer is expected (for
example a component that runs before signing keys are deployed), and SHOULD treat
every record reported with `signed` false as unauthenticated.

The declaration is what makes the profile safe to accept. `record_hash` does not cover
the signature, so removing a signature from a signed record leaves its hash and every
reference to it intact; a verifier that accepted any unsigned record would accept the
stripped record. A record that declares `signed` and has no signature fails with
`signature_missing` (PEL section 5.2, step 6) whatever the verifier accepts, and a
record that declares nothing is never verified as chained-only, so accepting the
profile does not downgrade records that did not ask for it. Records made before the
profile was registered, signed or not, declare nothing and verify as before.

A `digest-only` declaration says that the content will not be supplied. It does not
weaken any check: the content hash still binds the content, and content supplied to a
verifier is still compared. A low-entropy withheld content remains open to the guessing
attack of section 9, since its hash is in the record.

## 16. References

The following documents are referenced by this specification.

- [CPL.md](./CPL.md) — the Coordinate Provenance Layer specification: the record model,
  chaining, bundles, validation, and privacy.
- [PEL.md](./PEL.md) — the Provenance Encoding Layer specification: canonicalization,
  hashing, signing, registries, verification, and trusted timestamps.
- [DECISIONS.md](./DECISIONS.md) — the confirmed operator decisions D1 through D18 and
  their amendments.
- [CLAIMS.md](../CLAIMS.md) — the claims register and the non-claims this document
  mirrors in section 4.

External references:

- RFC 2119 — Key words for use in RFCs to Indicate Requirement Levels.
- RFC 3161 — Time-Stamp Protocol.
- RFC 3339 — Date and Time on the Internet: Timestamps.
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA).
- RFC 8785 — JSON Canonicalization Scheme.
- RFC 5652 — Cryptographic Message Syntax (CMS) (optional; the token format of PEL
  section 7.3 is a CMS SignedData encoding).


## Bundle disclosure review

A bundle discloses its version, subject name and digest, all serialized
receipts, and optional public key entries. Receipts include IDs and timestamps,
origin and producer metadata, input IDs and hashes, transformation parameters
and prompt hashes, optional context and provider request IDs, all extension
names and values, and integrity hashes and signature metadata. The bundle may
also carry timestamp tokens and public-key validity windows. An accompanying
artifact discloses its own bytes separately.

Treat stable identifiers, digests, keys, timestamps, and any correlation
metadata as potentially linkable. A pseudonym or unkeyed hash can still link
records or enable guessing. Review extension values and artifact bytes under
the publisher's data policy before export. Run
`python scripts/review_bundle_disclosure.py case.json.provenance.json` locally
to list every disclosed leaf and flag common correlation fields. The output
contains the actual values and belongs in the same access boundary as the
input bundle. Assess the values and any combined inferences with a human
reviewer.
