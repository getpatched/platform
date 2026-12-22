# Read-only draft review

Run [premerge.py](../scripts/premerge.py) manually on a trusted Platform
checkout before merging a package patch. It reads public GitHub metadata
and independently supplied reports. It never checks out the package,
executes a test from a PR, dispatches jobs, writes status, stages or
publishes. It needs no tokens. Use the existing protected push path for
post-merge verification. Keep stock, documentation and cleanup PRs outside
this optional patch review.

## Check a draft with incomplete evidence

Use an operator-pinned draft CI receipt and the digest from the original
review record. The receipt alone always returns a hold. Use `-` for stdin.

```sh
python3 -IB scripts/premerge.py --request receipt.json --sha256 "$receipt_pin"
```

The check requires an open, mergeable draft in the same public package
repository. Both the PR base and configured target branch must be protected
and at the reviewed stock commit. Review both parent commits, merge tree,
successful package workflow and attempt, selected target job and live
artifact. An expired artifact, quota failure or new commit requires
reconciliation. Never reuse an earlier result after a change.

## Compare independent evidence

A trusted reviewer outside the package PR must verify the origin of the
Platform reports, the exact approved test identifiers and the trial
binding. Obtain the expected archive digest from the independent producer.
Do not take pins, policy or case selection from the PR, its CI jobs or an
unreviewed model. The digest confirms the bytes only. If authenticity or
coverage is unknown, stop at the receipt check.

Prepare a private UTF-8 JSON object with the fields below. The operator
approves its exact SHA-256 separately. Keep the inputs outside Git.

| Key | Required value |
|---|---|
| `receipt` | Held CI receipt from the draft handoff, or the `draftCI` object in the Phase 4 record. It pins the public CI identity, trial and exact `source-provenance.json` and `package-policy.json` bytes. Require `originalSourceCompared` from the retained-source comparison. |
| `binding` | Corresponding Phase 4 binding including source, target, version, candidate binary hashes, retained source inventory, `advisory` and `patch`. For multiple patches use an ordered `patches` array of hashes instead of `patch`. Multiple advisories use `advisories` instead of `advisory`. Its canonical SHA-256 must equal the receipt's trial. |
| `tests` | Map every target and follow-up advisory to its independently approved installed test ID. Check the trusted runner is applicable. Unknown or unnamed cases stay on hold. |
| `policySha256` | Digest of the trusted catalogue bytes or the separately reviewed proposed policy for a new target. Preserve all mandatory follow-ups and check the rollout separately. |
| `evidenceSha256` | SHA-256 of the independent Platform reports ZIP. Never substitute a package CI archive. |

The following example abbreviates hashes. Preserve the complete original
objects, including extra binding fields. The trial digest covers UTF-8
bytes from Python `json.dumps(binding, sort_keys=True, separators=(",", ":"))`.
Use 40 hex digits for Git revisions and the tree, and 64 for SHA-256.
Only the GitHub artifact digest includes the `sha256:` prefix. See the
[executable example](../verification/test_premerge.py) for a complete fixture.

```json
{
  "receipt": {
    "mode": "pre-merge inputs only", "status": "hold",
    "advisoryVerified": false, "releaseAuthorized": false,
    "originalSourceCompared": true, "trial": "<binding hash>",
    "ci": {
      "package": "sample", "target": "ubuntu-focal-amd64", "pr": 2,
      "branch": "main", "base": "<stock>", "head": "<proposal>",
      "merge": "<merge commit>", "tree": "<merge tree>", "pin": "<shared workflow>",
      "run": 3, "attempt": 1, "artifact": 5, "digest": "sha256:<artifact hash>"
    },
    "files": {"source-provenance.json": "<hash>", "package-policy.json": "<hash>"}
  },
  "binding": {
    "source": "sample", "target": "ubuntu-focal-amd64", "version": "1+getpatched1",
    "advisory": "CVE-2025-12345", "patch": "<patch hash>",
    "binaries": {
      "sample-bin_1+getpatched1_amd64.deb": "<hash>",
      "sample-dev_1+getpatched1_all.deb": "<hash>"
    },
    "sourceBundle": {
      "sample_1+getpatched1.dsc": "<hash>", "sample_1.orig.tar.gz": "<hash>",
      "sample_1+getpatched1.debian.tar.xz": "<hash>"
    }
  },
  "tests": {"CVE-2025-12345": "approved"},
  "policySha256": "<catalogue hash>", "evidenceSha256": "<reports ZIP hash>"
}
```

```sh
python3 -IB scripts/premerge.py --request review.json --sha256 "$operator_pin" \
  --policy proposed-packages.json --archive independent-reports.zip
```

Omit `--policy` to use the checkout's catalogue. A proposed catalogue may
introduce a new package on an existing, unchanged target profile. For an
enrolled package and target, use the trusted catalogue including its
mandatory follow-ups. Keep original file bytes.
Targets enrolled in the separate installed-runtime workflow always hold
here. They require independent runtime reports and a comparison with
the exact candidate binaries. This local command does not run that workflow.

### Prepare a proposed enrollment

Use the reviewed proposal from the trusted Platform checkout. Compare
the generated file to the policy digest supplied independently by the
operator before using it with this check. The proposal is a private
channel draft. Never install it as the live catalogue.

```sh
python3 -B scripts/enrollment_proposal.py verification/enrollment/gpgme-focal.json "$private_dir/packages.json"
```

The example uses the serial 2 proposal. For a private serial 3 review,
select `verification/enrollment/gpgme-focal-serial3.json` and a new
output directory. Both proposals remain unverified. Never reuse package
CI from a different serial or submit gateway fixture data as evidence.

The GPGME Focal build job requires the target-specific workflow and test
evidence at `48d581a498b3b174ac10feb9079562f602d015db`. The drift job
cannot supply either. Changing the caller requires a fresh draft CI run
and a new comparison of the exact recipe tree. The protected push check
still applies after merge.

### Check the installed baseline

Where the reviewed installed baseline differs from the source version,
hold for compatible installed evidence. This includes the Debian Python
msgpack binary rebuilds. Preserve the [source and binary pins](debian-verification.md).

The ZIP contains root-level Platform reports, including source and package
policy, build provenance, binary manifest, release candidates with source
and provenance inventories, installed hook hashes, upstream checks,
signed repository test results, verification-only eligibility report,
image identities, both installed pairs, advisory comparison, both scanner
reports, both raw Trivy reports (`<source>-trivy-before.json` and
`<source>-trivy-after.json`) and their corresponding `-metadata.json` files,
the verification feed and both dpkg status files.
Both dpkg and Trivy inventories must identify each release binary and
regression helper exactly once at its expected version and architecture.
The installed feed checks cover the advisory package lists. Scanner
assessment remains a separate review.
No unpacking is necessary. Limits are
64 MiB compressed, 128 MiB expanded and 512 entries. No executables run.

Exit 1 means hold. Keep the failed record and fix the reported input or
coverage gap before retrying. Exit 0 means the supplied evidence is
consistent with the pinned tree. Review unrelated GetPatched records in
`otherFindings` and the separate Trivy records in the advisory comparison.
Both authorization flags stay false. A fresh human or
independent reviewer must still check [the full checklist](debian-verification.md#pre-merge-evidence-checklist)
and [scanner assessments](scanner-assessments.md). This check cannot supply
missing installed outcomes, establish independent authorship, approve a
merge, replace a hosted verification run or change a catalogue decision.

## Collect independent draft reports

Use [draft_evidence.py](../scripts/draft_evidence.py) on the trusted
review machine with OpenSSH 8.2 or newer. Keep the original three-field
Factory request unchanged. Obtain its SHA-256 from the operator record.
Obtain the proposed policy and the approved advisory-to-case JSON map
with their file digests from the independent reviewers. Pin the verifier's
single Ed25519 public key file through a separate trusted channel before
accepting any reports. Never accept pins from a candidate, a package CI
job or the report bundle. Reconfirm current key authorization before replay.

The independent producer supplies the reports ZIP, an exact JSON statement
and its detached OpenSSH signature in namespace
`getpatched-draft-reports-v1`. The statement contains exactly these fields.

| Field | Required value |
|---|---|
| mode | `draft-verification-only` |
| requestSha256 | Digest of the original request bytes |
| trial | Factory binding fingerprint from the held receipt |
| policySha256 | Digest of the proposed catalogue bytes |
| casesSha256 | Digest of the approved case map bytes |
| evidenceSha256 | Digest of the complete reports ZIP |

Use lowercase SHA-256 hex without a prefix. Preserve whitespace and final
newlines. The collector verifies the statement before processing the
archive, then sends a private copy to the existing premerge checks.

```sh
python3 -IB scripts/draft_evidence.py \
  --request "$request" --sha256 "$request_pin" \
  --policy "$policy" --policy-sha256 "$policy_pin" \
  --cases "$cases" --cases-sha256 "$cases_pin" \
  --key "$verifier_public_key" --key-sha256 "$key_pin" \
  --statement "$statement" --signature "$signature" --archive "$reports"
```

Exit 1 retains the hold. Exit 0 confirms a consistent review only.
Keep the original receipts and pin sources for audit. The producer
identity must remain separate from package authors and builders. No
producer key is installed by this command. A functional case, an unsigned
archive or a package workflow artifact cannot supply independent evidence.

### Prepare a draft statement on the independent runner

Use a fresh output path in a private runner directory. Obtain the ZIP digest
from the independent job inventory and all other pins from trusted review
records. Never accept pins supplied by the package under review.

```sh
python3 scripts/draft_producer.py --request "$request" --sha256 "$request_sha" \
  --policy "$policy" --policy-sha256 "$policy_sha" \
  --cases "$cases" --cases-sha256 "$cases_sha" \
  --archive "$reports" --archive-sha256 "$reports_sha" --output "$statement"
```

A hold leaves the destination untouched. Never reuse an earlier statement
after a failed run. Exit zero means only that replay succeeded and the
unsigned statement was created. Retain the output including other findings.
Independent authentication and consumer replay remain required. This tool
neither generates missing test results nor grants signing or release authority.

### Private build provenance

In a disposable independent Platform checkout with the reviewed catalogue
and pinned evidence tooling, use a clean recipe checkout at the exact CI
merge commit. Check the commit, tree and policy digest before starting.

```sh
python3 -IB scripts/build-package.py --source "$recipe" --target "$target" \
  --output "$fresh_private_directory" --build-only
```

Exit 3 with a matching build-only hold records a partial build after package
extraction and inventory checks. Verify cleanup and retain source and build
provenance, binary manifest and upstream evidence. Compare all hashes with
the trial before reuse. No release candidates are staged. This mode cannot
supply installed outcomes or replace a complete independent run.

Build-only explicitly omits both installed regression invocations while
retaining upstream tests. The resulting build-provenance record carries
`verificationScope=build-only` and is ineligible for full premerge replay.
The default verification command still requires both regression phases.

To compare a private rebuild with the original Factory request, retain
`output/{binary-manifest,build-provenance,build-only-hold}.json` under the
job directory. Pin its SHA-256 inventory independently using paths relative
to that directory (for example `output/binary-manifest.json`). Use the
original request and proposed catalogue pins.

```sh
python3 -IB scripts/premerge.py --request "$request" --sha256 "$request_pin" \
  --policy "$policy" --partial-build "$job" --build-sha256 "$inventory_pin"
```

This command always exits on hold. The partialBuild count compares the
three pinned metadata documents with the trial's complete binary inventory.
It does not read other inventory entries, prove runner identity, or verify
the actual binaries. Keep CI gaps visible and use the separate authenticated
full review for any later release decision.

For private reproducibility comparisons use a fresh output directory for
each run. First add `--build-root /home/builder` to match the Factory path,
leaving the default single job unchanged. If needed, separately vary
`--build-jobs 4`. Both require `--build-only`. Compare the recorded build
path, job count, toolchain inventory, original source, recipe commit and
every package hash. Keep failed attempts and unresolved differences visible.

For packages with optional Valgrind support, compare the default build
against a separate private `--build-only --valgrind-dependency-only` run.
This leaves all declared dependencies in place. Check build-toolchain.tsv
for actual presence before interpreting results. Verification always
installs Valgrind. A diagnostic result never replaces verification.
