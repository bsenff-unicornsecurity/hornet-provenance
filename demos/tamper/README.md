# Tamper campaign

Claim K1 in [docs/CLAIMS.md](../../docs/CLAIMS.md) says that any change to the content,
a record, or the ancestry of a signed chain is detected. This campaign tests that claim
against a real bundle: the five signed records of the [multi-agent demo](../multi-agent/).

```
python demos/tamper/campaign.py          # prints the summary, writes RESULTS.md
python demos/tamper/campaign.py --full   # also prints every mutation
```

Each mutation is verified with `verify_bundle`, the demo's key file and the artifact bytes.
The campaign exits with 1 if any mutation that must be detected is accepted, which is a
critical finding. It exits with 3 if a mutation documented as accepted by design is
rejected, which means the table below is out of date.

## What is mutated

- **Every field of every record** (every member and array element, at every depth): the
  field is removed, its value flipped (one character, one number or one boolean), set to
  `null`, or emptied if it is a container. Every object gets an unknown member, every array
  with two or more entries is reversed, and every signature gets a malformed
  `timestamp_token`.
- **The record list**: each record is dropped or duplicated, and the records are put in
  each of the other 119 orders.
- **The graph**: a parent is swapped for another record, with and without recomputing the
  hash and re-signing. The re-signing is done with an untrusted key, with the pipeline key
  (an insider), and with the pipeline key re-signing the human approval as well.
  Ancestors are dropped with the reference rewritten away. Orphans are added, signed by a
  trusted key and by an untrusted one.
- **The subject and the artifact**: the subject hash is flipped or swapped to another
  record's content together with the artifact. The artifact is substituted by different
  text, by one changed byte, by a trailing newline, or by an empty file. The bundle is
  truncated to an intermediate record.
- **The envelope**: `bundle_version`, an unknown top-level member, a missing `subject`.
- **The keys**: every record is re-signed with an untrusted key, and the attacker ships its
  key in `bundle.keys`, which never confers trust. Every record is re-signed with the other
  trusted key, both claiming the original `signer_id` and as itself.

## Accepted by design

The specification documents a few changes that a valid chain does not rule out. The
campaign expects them to verify, and says why:

| Change | Why it verifies | Where it is caught |
|---|---|---|
| Object members reordered; bundle re-serialized | Not a change: JCS fixes the member order and whitespace (PEL 2.1). | Nothing to catch. |
| A well-formed `timestamp_token` added | The token is outside the record hash and the signing input and never changes `valid` (SECURITY-CONSIDERATIONS 8, PEL 7.5). | A relying party that needs trusted time validates the token itself. |
| `subject.name` changed | Informational only (CPL 5.1). | Nothing to catch. |
| Truncation to an intermediate record, verified **without** the artifact | The shorter bundle is complete for the record it contains (SECURITY-CONSIDERATIONS 12). | With the artifact bytes it fails with `artifact_mismatch`. |
| A record re-signed by **another trusted key**, under that key's own `signer_id` | The record hash does not cover the signature, so any pinned key can re-sign a parent without breaking its children's links (SECURITY-CONSIDERATIONS 13). | Only by the relying party's attribution check: compare each record's `key_id` in the report with the key expected for that step. The campaign runs this check, and it catches every case. |
| The same, claiming the original `signer_id`, against a key file **without** `signer_id` pins | Without a pin, a trusted key may sign as any `signer_id` (PEL 5.1). | With `signer_id` pinned in the key file (as the demo does), `signer_mismatch`. Otherwise, by the attribution check. |
| The insider rewrite: the pipeline key swaps a parent of the review and re-signs the review and the human approval as itself | A trusted key can sign anything (SECURITY-CONSIDERATIONS 4). | By the attribution check: the approval is no longer signed by the approver's key. If the insider claims `demo-approver`, the `signer_id` pin rejects it with `signer_mismatch`. |

So re-signing a parent with another trusted key is detected **only** by `signer_id` pinning
and by checking the key of each record, as SECURITY-CONSIDERATIONS section 13 requires of
relying parties. `verify_bundle` alone does not detect it.

## Results

[RESULTS.md](RESULTS.md) holds the latest run: a summary by mutation class, the by-design
list with the attribution-check outcome, and every mutation with its `error_code` and
`error_path`. The file is deterministic: it carries no machine or time information (the
campaign prints the Python version and platform to stdout only), so every machine writes the
same bytes. `tests/python/test_demos.py` reruns the campaign on every test run and checks that
the committed RESULTS.md is current, and the CI `demos` job does the same.
