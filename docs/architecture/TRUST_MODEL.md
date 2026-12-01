# CPL Trust Model

This document is informative. It describes the trust rules the v0.2 specification
defines; the normative text lives in [PEL.md](../specs/PEL.md) and
[CPL.md](../specs/CPL.md).

## 1. Overview

v0.2 uses pinned-key trust (decision D4): a verifier trusts exactly the Ed25519
public keys in its own key file, as defined in PEL section 5.1. Nothing inside a
record or a bundle confers trust; the keys a record references and the optional
`keys` array a bundle may carry are data to be checked, never an authorization to be
accepted. v0.2 has no certificate hierarchy and no central authority; what the
verifier trusts is a list of public keys it obtained itself. The roadmap for moving
beyond pinned keys is sketched in section 10.

## 2. What a Signature Attests

A signature is closest to a notary witnessing a signature. The signer, named by
`signer_id`, attests that it observed `producer_id` produce this record (decision
D12). The signer is not the producer: an orchestrator may sign the work of the agent
and model it ran, and that distinction is part of the design.

The signature attests the record as signed: the origin, the input references and
their hashes, the operation, the context, the extensions, and both hashes in the
integrity block. It does not attest:

- the trustworthiness of the underlying provider or model
- the accuracy of the content — a signature proves what was claimed, not that the
  claim is true
- that a model actually ran — it proves only that a trusted signer attested to the
  record

The signature itself covers the whole record except its own value: the signing input
is the canonical (JCS) bytes of the record with `integrity.signature.value` removed,
so `algorithm`, `key_id`, `signer_id`, `signed_at`, both hashes and every other
member are all signed (PEL section 4.3).

## 3. The Key File

The key file is a JSON array of entries, each entry an object (PEL section 5.1):

- `key_id` (required) — the key identifier, per section 4
- `algorithm` (required) — the string `ed25519`
- `public_key` (required) — base64url without padding of the 32-byte public key
- `signer_id` (optional) — when present, the only `signer_id` this key may sign as
- `not_before` and `not_after` (optional) — inclusive validity bounds for the
  claimed `signed_at`

The example below is the key file from PEL section 5.1, holding the RFC 8032 TEST 1
key used by the specification's worked examples:

```json
[
  {
    "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
    "algorithm": "ed25519",
    "public_key": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "signer_id": "example-signer"
  }
]
```

Loading a key file fails with `invalid_key_file` when it is not valid JSON as
parsed by the strict rules, is not an array, or an entry carries a missing or
unlisted member, the wrong type, an algorithm other than `ed25519`, a public key
that fails strict decoding or is not 32 bytes, a `key_id` that does not match the
value derived from `public_key`, a duplicate `key_id`, or a `not_before` later than
`not_after` (PEL section 5.1). An empty array is valid and trusts nothing. The key
file is distributed out of band, and it is itself the trust anchor: it must be
obtained through a channel the verifier can trust, because the verifier has no
cryptographic way to check it.

## 4. Key Identifiers

A `key_id` is `ed25519:` followed by the base64url encoding, without padding, of the
SHA-256 digest of the 32-byte public key (PEL section 4.2). It is a lookup handle,
not a trust anchor: it names an entry in the key file, and trust comes only from the
entry being there and matching. Two records signed by the same key carry the same
`key_id`, and the verification report exposes it so a verifier can see which pinned
key signed which record.

## 5. Verification Against Pinned Keys

The signature-related steps of the single-record verification procedure (PEL
section 5.2), in order, each with the code it reports when it fails:

1. `signature_missing` — the record has no `integrity.signature` and a signature is
   required, as it is for every record in chain verification (CPL section 4.5). An
   unsigned record can still verify on its own; the report then says
   `signed: false`.
2. `unsupported_algorithm` — `algorithm` is not `ed25519`; the algorithm registry
   (PEL section 6) defines which identifiers are reserved for other algorithms that
   v0.2 does not implement.
3. `malformed_signature` — the base64url `value` fails strict decoding: wrong
   alphabet, wrong length, or non-zero trailing bits (PEL section 4.4).
4. `unknown_key` — the `key_id` has no exact-match entry in the key file, or no key
   file was supplied.
5. `signer_mismatch` — the entry's `signer_id` differs from the signature's
   `signer_id`.
6. `key_outside_validity` — the claimed `signed_at` falls outside the entry's
   `not_before`/`not_after` window.
7. `signature_invalid` — the decoded signature does not verify over the signing
   input with the entry's public key (PEL section 4.3), including any signature
   whose `S` is not less than the group order `L`.

The steps run in this order and stop at the first failure (fail-closed); the result
is a report with `valid`, `error_code` and `error_path`, not an exception
(PEL section 5.3).

## 6. Validity Windows, Rotation and Revocation

The `not_before` and `not_after` bounds on a key file entry bound the claimed
`signed_at`: a record signed with a key outside its window fails with
`key_outside_validity`. The window is a check on the signer's claim, and signed_at
is not a trusted time.

Trusted time instead comes from an optional RFC 3161 time-stamp token carried in
`integrity.signature.timestamp_token` (D17; PEL section 7, [PEL.md](../specs/PEL.md)).
Its message imprint is over the signature bytes, so the token dates the signature and,
because the signature covers `record_hash`, the signed record content; it is not proof
of authorship. The token is outside `record_hash` and the signing input, so it can be
added after signing and anyone can strip it without detection, which is why a relying
party that needs trusted time requires a valid token by its own policy. Its presence,
absence or content never changes the verification result — `valid`, `error_code` and
`signed` alike — and v0.2 verifiers are not required to evaluate it. The time-stamping
authority's trust anchors are configured separately from the key file, which holds
signer keys only.

Rotation works by adding the new key to the key file and closing the old entry's
window with a `not_after` bound; records signed within the window keep verifying.
Revocation in v0.2 is performed only by removing the key from the key file. After
removal, every record signed with that key fails with `unknown_key`, so a verifier
who updates the key file drops the compromised key entirely. v0.2 has no revocation
lists and no online status checking: a key file is the whole statement of what the
verifier trusts, and it is the verifier's responsibility to keep it current.

## 7. Keys in Bundles Are Informational

A bundle may carry an optional `keys` array of key-file entries (CPL section 5.1).
It is informational: a verifier never uses it for trust and never lets it override
the verifier's own key file. Trust comes only from the key file the verifier loaded
itself (CPL section 5.4 passes the loaded key file, never the bundle's keys, to the
chain verification algorithm). The verifier still checks that each entry has the
shape of PEL section 5.1 and may report a malformed one; the keys themselves remain
a convenience for a reader who wants to see which keys signed a bundle without
keeping a separate file.

## 8. Threat Summary

With pinned keys, the protection boundary is the key file.

Protected against:

| Threat | How |
|---|---|
| Tampering with a record after signing | `record_hash` and the Ed25519 signature fail |
| Tampering with the chain (swapping or reordering records) | Hash linkage, topological order and acyclicity checks fail (CPL section 4.5) |
| An untrusted or unknown signer | The key is not in the verifier's key file: `unknown_key` |
| A key signing outside its agreed window | `key_outside_validity` |
| A compromised key, once detected and removed | Records it signed stop verifying: `unknown_key` |

Not protected against:

| Threat | Why |
|---|---|
| A signer lying about what it observed | The signature attests the observation, not its truth; the signer is not the producer |
| Work done outside the recorded process | A chain covers only what was recorded |
| A compromised key, before it is removed from key files | Every verifier still holding the key still verifies its signatures |
| A tampered or substituted key file | The key file is the trust anchor; nothing inside a record vouches for it |
| Underlying provider misbehavior | CPL tracks claims and hashes, not provider integrity |

## 9. Operational Guidance

For emitters:

1. Generate Ed25519 key pairs offline with a cryptographically secure source; the
   private half never needs to be anywhere near a verifier.
2. Protect private keys: a hardware security module where available, a file with
   restricted permissions in development. A private key in a repository or a bundle
   defeats the model.
3. Use one key per signing role, so that the failure of one role (a build pipeline,
   a reviewer, an operator) is isolated from the others.
4. Publish the public halves in a key file, one entry per key, each with its
   `key_id`, `algorithm`, `public_key` and, when the role is fixed, its
   `signer_id`.
5. Set `signer_id` per key file entry so the verifier can reject a key signing as a
   role it was never pinned for.

For verifiers:

1. Obtain the key file through an authenticated channel and treat it as a security
   artifact: review every entry before adding it.
2. Pin only the keys you intend to trust; an empty key file is valid and trusts
   nothing.
3. Check the report per record: `key_id` tells you which pinned key signed the
   record, and `signer_id` (checked against the entry) tells you which role signed
   it.
4. Keep the key file current: rotation adds entries with closed windows, and
   removal is the only revocation in v0.2.

## 10. Roadmap (v0.3): Certificate Chains

Certificate chains are not part of v0.2. The HORNET project does not operate a
certificate authority. Delegated key authority — for example, certificates an
organization issues for the keys of its emitters, so a verifier can pin an
organization instead of every emitter — is planned for v0.3, and when it lands it
will be specified in the specs, not described here. The v0.1 JSON certificate format
and the `signature.certificate_chain` member were removed in v0.2 (decision D4), and
the names they used are now reserved identifiers only. This section exists so that
readers of v0.2 documents do not mistake pinned-key trust for a certificate model:
no certificate_chain member, no root CA or intermediate CA in the format, no CRL or
OCSP checking, and no ecdsa signatures — v0.2 signs with Ed25519 only.

## 11. Tenant policy and historical verification

For a tenant-scoped export, supply the verifier with public keys pinned for
the authorized producer or service. Check the expected case and tenant
against the signed records after verifying the chain. The expected values
come from the relying party's trusted case context or export manifest.
A shared key used by a signing service across tenants needs authorization
at the signing boundary. The case extension gives the verifier evidence of
what the service asserted.

Key-file removal rejects all signatures under the removed key. A PEL
validity window compares the signer's claimed `signed_at`, which an attacker
holding a compromised key can backdate. An accept-before policy needs a
trusted time bound for the specific signature. A relying party can check an
RFC 3161 token separately under a specified timestamp authority policy,
including its signature and message imprint. The token shows that the
specific signature existed by the attested time. The CPL v0.2 verifier's
verdict covers only the token's syntax (PEL section 7.5).

Keep the historical verification record and relevant trust material as
required for audit. A new signature applied after a compromise is a new
attestation to the existing record hash. Its signer and time are distinct
evidence. Child references continue to bind the same record bytes.

## 12. Related Documents

- [PEL.md](../specs/PEL.md) — the key file, key identifiers, signing and verification
- [CPL.md](../specs/CPL.md) — the record model, chaining, bundles and validation
- [DECISIONS.md](../specs/DECISIONS.md) — operator decisions D1-D18 governing v0.2
- [OVERVIEW.md](./OVERVIEW.md) — the architecture overview
- [CLAIMS.md](../CLAIMS.md) — the claims register and the non-claims

- [Hosted verification](./HOSTED_VERIFICATION.md) describes proposed key publication and verification boundaries.
