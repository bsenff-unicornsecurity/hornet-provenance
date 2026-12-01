# Release provenance scripts

These scripts build the release chain described in
[provenance/DESIGN.md](../../provenance/DESIGN.md). The chain is made of CPL v0.2 records
that start at a genesis record and end at one release record per published artifact. They
use the `hornet_cpl` SDK directly (`record`, `signing`, `pel`, `chain`) and need the `sign`
extra:

```bash
pip install -e 'src/python[sign]'
```

| Script | Records | Signer |
|---|---|---|
| `genesis.py` | genesis, one decision per D1..D18 row and per Amendments paragraph (retroactive) | operator |
| `emit_card_record.py` | run, card work, review, verify for one card | harness (live) or operator (`--retroactive`) |
| `emit_merge_record.py` | merge for one card | operator |
| `compose_release.py` | build and release per artifact, plus one bundle per artifact, self-verified | operator |

`release_chain.py` is the helper module the scripts share: git recipes, the record
directory, idempotent emission and signing.

## Rules the scripts follow

- **Keys.** Each script signs with the private key file passed as `--key`: one line of
  unpadded base64url, mode 0600, as written by `hornet-cpl keygen`. The scripts read
  nothing from the environment. The operator can still keep the paths in
  `HCPL_OPERATOR_KEY_FILE` / `HCPL_HARNESS_KEY_FILE` and pass `--key "$HCPL_OPERATOR_KEY_FILE"`.
  No key material and no key path is ever printed, including in error messages. Only
  public keys live in the repository, in `provenance/keys.json` (PEL 5.1, with
  `signer_id` `operator` and `harness`).
- **Output.** Each record is written to `provenance/records/<uuid>.json` (the record_id
  without `cpl:`) as JCS bytes plus LF. Existing files are never overwritten. Each record
  produces one stdout line: `created|unchanged <label> <step>:<key> <record_id>`.
- **Idempotency.** A record isn't emitted again when an existing record already matches it
  on step, key, producer, operation, content hash, input refs (in order) and signer_id.
  Running a script twice with the same inputs creates nothing new. If the same step and
  key would get a different record, the script refuses with exit 2; this applies to every
  step except `run` and `verify`, which may have several records per card. To replace a
  record, remove it on purpose first.
- **Hashes.** Every content and every non-record input is hashed over its exact bytes
  (DESIGN.md section 4):
  - a card's work content is its patch, the output of `git diff --binary ... <first parent> <merge> -- . ':(exclude)provenance'`
    run with `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`;
  - a merge's content is the tree manifest of the merge commit, which excludes `provenance/`;
  - the ask is bound as the document `ask:<card key>`.
- **Base state.** The base state of a work or merge record is the merge record whose
  content is the first parent's tree manifest, or the genesis record when the first parent
  is the baseline. A commit made outside the card flow (for example a direct planning
  commit) has no merge record. In that case the scripts use the nearest first-parent
  ancestor that has one and print a warning. `compose_release.py` does this only with
  `--allow-ancestor`.
- **Exit status.** 0 on success. 1 when a composed bundle does not verify. 2 for a usage,
  input or chain-linkage error, printed as one `error:` line on stderr.

## Board JSON

`--board-json` takes one card object, a list of cards, or `{"cards": [...]}`. A card
looks like this:

```json
{
  "card_key": "HCPL-85-4",
  "ask": "the ask exactly as submitted",
  "after": ["HCPL-85-1"],
  "metadata": {
    "merge_commit": "<40-hex squash-merge commit>",
    "model": "<model id>",
    "model_version": "<model version>",
    "graph_run_id": "<orchestrator run id, optional>",
    "decisions": ["D9", "D13"],
    "review_model": "<review model id>",
    "review_model_version": "<review model version>",
    "operation": "edit"
  }
}
```

- `operation` is optional. When it's absent the script uses `generate` if the merge only
  adds files, and `edit` otherwise.
- Every card in `after` must already have a work record. So must every decision it
  depends on have a decision record.
- A missing `graph_run_id` leaves out `context.provider_refs`, and the run record's
  description says the request identifier was not preserved.

## Genesis (HCPL-85-3, operator)

```bash
python scripts/provenance/genesis.py \
  --baseline <baseline commit> \
  --review-report <path to the 2026-09-21 review report> \
  --plan <reviewed plan supplied by the operator> \
  --statement-file <genesis statement file> \
  --recording-commit <commit whose DECISIONS.md is recorded> \
  --key "$HCPL_OPERATOR_KEY_FILE"
```

The review report and the plan are bound by hash only; their bytes are not published.
Next, record every card completed before live emission, in merge order and with the
operator key:

```bash
python scripts/provenance/emit_card_record.py HCPL-00-1 --retroactive \
  --board-json board.json --key "$HCPL_OPERATOR_KEY_FILE" --signer-id operator \
  --run-payload run.json --review-report review.md
python scripts/provenance/emit_merge_record.py HCPL-00-1 --retroactive \
  --board-json board.json --key "$HCPL_OPERATOR_KEY_FILE"
```

## Live emission (HCPL-85-4 and 85-5)

When a card is done and squash-merged:

```bash
python scripts/provenance/emit_card_record.py <card key> \
  --board-json board.json --key "$HCPL_HARNESS_KEY_FILE" --signer-id harness \
  --run-payload <result payload> --review-report <review report> \
  --verify-report <junit.xml> --verify-tool pytest@8.3.4
python scripts/provenance/emit_merge_record.py <card key> \
  --board-json board.json --key "$HCPL_OPERATOR_KEY_FILE"
```

Then commit `provenance/records/`. The CI `provenance` job verifies each record against
`provenance/keys.json`.

## Compose the release during the approval pause

`release.yml` builds and attests the artifacts, uploads them to a draft GitHub Release,
and then waits for approval in the `release` environment. While it waits:

```bash
gh release download v1.0.0 --dir dist
gh attestation verify dist/hornet_cpl-1.0.0-py3-none-any.whl --repo <owner>/<repo> \
  --signer-workflow <owner>/<repo>/.github/workflows/release.yml \
  --source-ref refs/tags/v1.0.0 --source-digest <release-source-sha> --deny-self-hosted-runners
gh attestation download dist/hornet_cpl-1.0.0-py3-none-any.whl --repo <owner>/<repo> # writes <digest>.jsonl

python scripts/provenance/compose_release.py \
  --artifact dist/hornet_cpl-1.0.0-py3-none-any.whl \
  --artifact dist/hornet_cpl-1.0.0.tar.gz \
  --artifact dist/hornet-cpl-1.0.0.tgz \
  --artifact dist/hornet-verification-worker-1.0.0.zip \
  --artifact dist/hornet-cpl-vendor-<12-char-source-sha>.zip \
  --attestation <attestation>.jsonl \
  --release-commit v1.0.0 --keys provenance/keys.json \
  --tool-version python-build=<version> --tool-version npm=<version> --tool-version git=<version> \
  --key "$HCPL_OPERATOR_KEY_FILE"

gh release upload v1.0.0 provenance/bundles/*.provenance.json
git add provenance && git commit -m "provenance: release chain for v0.2.0"
```

`compose_release.py` verifies every bundle it writes with `hornet_cpl.chain.verify_bundle`,
checking it against `provenance/keys.json` and the artifact's bytes. Once all bundles are
attached, approve the `release` environment. The publish job then re-checks the artifact
digests and runs `hornet-cpl verify-chain --artifact` on each bundle before it publishes.

A third party verifies a release like this:

```bash
hornet-cpl verify-chain --bundle <artifact>.provenance.json \
  --keys provenance/keys.json --artifact <artifact>
```

## Tests

`tests/python/test_provenance_scripts.py` builds a throwaway git repository and runs the
full synthetic chain: genesis, decision, run, work, review, verify, merge, build and
release. The chain is signed with the RFC 8032 section 7.1 TEST 1 key (as operator) and
TEST 2 key (as harness). The tests check that:

- every record passes `hornet-cpl verify --require-signature`;
- every bundle passes `verify_bundle`, with its artifact binding;
- re-running the scripts creates no new record;
- a conflicting record is refused;
- no key material or key path appears in any output.
