# tokenwatch

A local CLI that scans a repository for accidentally committed secrets — API keys, tokens, passwords, private keys, database connection strings — before they travel further than they should.

Runs against the current working tree, the full git history, or both. Exits non-zero on any finding or if the CI workflow has been tampered with, so it drops straight into a pipeline or pre-commit hook as a hard gate.

## Why tokenwatch?

Secrets leak into repositories constantly, usually by accident: a developer hardcodes an API key while debugging, then commits and pushes it. Deleting it from the latest commit doesn't remove it from git's history — the object database keeps every version of every file, and anyone with clone access can walk that history and find it. tokenwatch checks both the present and the past.

## How it works

Five detection layers, run together on every file:

- **Pattern matching** — declarative regex rules for known secret formats, loaded from data (`tokenwatch/rules/*.json`, TW-I5): AWS access keys, GitHub tokens (`ghp_`, `ghs_`, `gho_`, fine-grained `github_pat_`), GitLab runner registration tokens (`GR1348`) and PATs (`glpat-`), Stripe live keys, JWT structure, PEM private key headers, database connection strings, Slack tokens and webhook URLs, generic bearer tokens and API key assignments, plus curated provider shapes from the gitleaks catalog (Age, Anthropic, Databricks, DigitalOcean, npm, PyPI, SendGrid, Shopify, Square, HashiCorp Vault, Postman, Sentry, and context-gated Twilio keys). Rules may require a keyword near the match and may carry a reviewed allowlist.
- **Assignment scanning** — keyword/value pairs such as `DB_PASSWORD=...`, including **unquoted** `.env`-style values, gated by entropy so placeholders like `changeme` or `os.getenv(...)` are not reported.
- **Entropy scoring** — a secondary signal for high-randomness strings that don't match any known pattern. The threshold is alphabet-aware: a 64-character hex secret tops out at 4.0 bits/char and could never reach a fixed 4.5 threshold, so the bar scales with each candidate's alphabet and length (capped at 4.5). File and module paths, UUIDs, and integrity hashes are filtered out before scoring.
- **Recursive decoding** (TW-I1) — base64 (including URL-safe and wrapped/MIME blocks), hex and percent-encoded runs are decoded and rescanned by the pattern and assignment layers, up to 3 levels deep, because a secret is often hidden one encoding deep. Entropy is not re-run on decoded content (deliberately opaque data would only add noise). Depth, candidate count, decoded size and emitted findings are all capped; mostly-binary decodes contribute only their printable runs; a finding is attributed to the line of the outer blob and labeled with its decode chain (e.g. `[decoded: base64->percent]`).
- **Composite pairing** (TW-I2) — two related signals that are only conclusive together become one finding: an AWS access key ID next to a 40-char `aws_secret_access_key` value, or a GitHub token next to GitHub-context use (`GITHUB_TOKEN=...`, `github_token: ...`, an `Authorization`/token header). Only the exact half findings are superseded (matched by span), so an unrelated secret sharing the line is still reported; the weaker assignment/entropy layers on both halves' lines are deduped per line, a pair repeated verbatim is reported only once, and a decoded lone half of a reported pair does not reappear. Pairing is proximity-bounded (both halves within 5 lines, inclusive), capped per file, and the finding's identity hash covers the whole of both halves (including the tail of an over-long AWS secret value), so a baseline binds to the whole pair. Halves that never meet (a lone key ID, a lone token) keep their existing single-signal detections. Assignment is nearest-half in line order (ties by offset), and a weak half may serve several strong halves, so reordering lines can re-pair halves and change a pair's fingerprint.

Findings are redacted before they're ever stored or printed: the mask keeps at most 25% of a secret's characters (proportional to its length), never a fixed 8.

The deliberate heuristic tradeoffs (short generic tokens, all-letter values, digest-context hex, HMAC metadata) are documented with their compensating layers in [SECURITY.md](SECURITY.md) and pinned by regression tests.

## Install

**pip (recommended):**

```
pip install tokenwatch-cli
```

**zip (no install, copy into project):**

Download the repository zip (GitHub → Code → Download ZIP) and extract the `tokenwatch/` folder anywhere inside your project. No dependencies beyond the Python standard library and `git` on PATH.

```
your-project/
  tokenwatch/
    __init__.py
    _version.py
    scanner_core.py
    ruleset.py
    rules/
      core.json
      curated.json
      PROVENANCE.md
    file_walker.py
    history_walker.py
    envelope.py
    main.py
    verify_online.py
```

Any folder name works. The CLI figures out its own location automatically.

**Supported Python:** 3.10 – 3.14 (`requires-python = ">=3.10"`).

## Getting started

Verify the tool is working correctly in your environment:

**pip:**

```
tokenwatch verify
```

**zip:**

```
python tokenwatch/main.py verify
```

This runs every detection layer against synthetic inputs and confirms false-positive suppression is working. If everything passes, you're ready to scan.

## Usage

The examples below use the pip form. For the zip layout, replace `tokenwatch` with `python tokenwatch/main.py`.

**Verify the installation:**

```
tokenwatch verify
```

**Scan the working tree:**

```
tokenwatch scan .
```

**Scan working tree and full git history** — catches secrets that were committed and later deleted:

```
tokenwatch scan . --history
```

**Emit the shared Gossamer JSON envelope** (stdout is pure JSON; everything else goes to stderr):

```
tokenwatch scan . --history --json
```

**Save a report** — same as scan but writes a timestamped JSON to `reports/` inside the scanned project:

```
tokenwatch report . --history
```

**Collect per-detector detection statistics** (opt-in; output is unchanged without it):

```
tokenwatch scan . --stats
tokenwatch scan . --json --stats
```

**List the loaded detection ruleset** (id, severity, source and label; validates the data first):

```
tokenwatch rules
tokenwatch rules --json
```

**Sign a baseline or state file** (Ed25519 detached signature, see [Baselines](#baselines-accepted-findings)):

```
tokenwatch sign .tokenwatch.baseline
```

**Check the exit code when scripting:**

```
tokenwatch scan . --history
echo $?
```

**Check whether detected credentials are live** (opt-in; sends each secret to its issuer — see [Online verification](#online-verification-tw-i4--opt-in-sends-secrets)):

```
tokenwatch verify-online . --yes
```

## GitHub Actions integration

Generate the workflow once:

```
tokenwatch init
```

Commit and push the generated `.github/workflows/tokenwatch.yml` (and `.tokenwatch_state`, see below) to activate the CI gate. Once active, the workflow runs `scan . --history` on every push and pull request.

Scanning is **read-only**: `scan` and `report` never create or modify workflows or state in the target repository. Only `init` writes CI configuration (or `scan --init-workflow` if you explicitly ask for it). If a read-only checkout prevents a write, tokenwatch reports a warning instead of crashing.

The generated workflow differs by install method. The pip layout installs a **pinned** tokenwatch version in CI and calls the console script directly. The zip layout calls the script by path, quoted. Both workflows declare `permissions: contents: read` and pin actions by commit SHA.

`fetch-depth: 0` is set in the generated workflow and is required — without it, Actions performs a shallow clone, `--history` can only see commits after the clone's truncation point, and the scan emits a `scan-coverage-gap` finding (first-class, exit 1) instead of silently under-scanning. Full history (`git fetch --unshallow`) restores complete coverage.

To regenerate or restore a workflow manually:

```
tokenwatch init
tokenwatch init --force
```

`--force` overwrites an existing file and shows a diff first.

## Tamper detection

`init` hashes the workflow file it generated and stores that hash in `.tokenwatch_state` at your repo root. On every subsequent scan, tokenwatch:

1. Recomputes the SHA-256 over the workflow's raw bytes and compares — any content change is flagged.
2. Parses every `run:` line and requires the scan step to be **exactly** `scan . --history` (or `python "<path>" scan . --history`). Shell operators such as `... || true` or `...; exit 0` are flagged, even if the stored hash was updated to match.
3. Treats a **missing or malformed state file as tampering**, not as a first-run baseline. Deleting state cannot silently re-baseline trust.

A tamper warning is printed to stderr before the scan runs and causes the process to exit 1, the same as a real finding. To restore a tampered workflow:

```
tokenwatch init --force
```

An intentional workflow edit does the same thing: a Dependabot bump of a pinned action SHA (or any manual edit) invalidates the state until `init --force` is run and the refreshed `.tokenwatch_state` is committed. Those PRs are red by design; merge deliberately and repair the state in the same window.

**Key handling:** commit both `.tokenwatch_state` and the workflow file, and protect changes to them with branch protection / required review. Anyone who can commit both can rewrite the baseline. For a cryptographic check, set a `TOKENWATCH_STATE_KEY` secret in CI: `init` then stores an HMAC-SHA256 of the workflow in state, and scans verify it, so an attacker who edits the workflow (and recomputes the plain hash) without the key is still caught. Losing the key means re-running `init --force` with a new one.

A detached Ed25519 signature over `.tokenwatch_state` (`.tokenwatch_state.sig`, verified against `allowed_signers`) is the durable alternative: commit it next to state and CI only needs the public key. See [Ed25519 signatures](#ed25519-signatures-preferred); `init` invalidates the signature, so re-sign after regenerating state.

## Suppressing false positives

**Inline suppression** — append `# tokenwatch: ignore` to any line to exclude it from working-tree findings:

```
key = "AKIAABCDEFGHIJKLMNOP"  # tokenwatch: ignore
```

Applies to working-tree scans only. History findings cannot be suppressed inline — they exist in committed blobs that are immutable.

**Ignore file** — add a `.tokenwatchignore` at your project root, one glob pattern per line, `#` comments allowed:

```
tests/*
*.example
fixtures/*
```

Patterns match both the full relative path and the bare filename. Note: `**` recursive matching is not supported — `tests/*` only matches files directly inside `tests/`, not nested subdirectories.

Ignore patterns apply to history too, which means they can hide leaked secrets from the history scan. When patterns exclude paths that appear in git history, tokenwatch emits a `scan-coverage-gap` finding (`non_scored`, gate-failing) unless you pass `--allow-ignored-history` to say the exclusion is intentional.

## Baselines (accepted findings)

Use a baseline when a finding is a known non-credential (a fake key in a test fixture, a public example token) and should stay visible without failing CI:

```
tokenwatch scan . --history --baseline .tokenwatch.baseline
```

If `--baseline` is not given, `.tokenwatch.baseline` in the scanned path is used automatically when it exists. With no baseline file, behavior is unchanged.

Format — versioned, human-reviewable JSON:

```json
{
  "version": 1,
  "entries": [
    {
      "fingerprint": "twfp1:<64 hex chars>",
      "path": "optional/for/readability.py",
      "rule": "PRIVATEKEY",
      "reason": "fake PEM used by a UI test fixture",
      "expires": "2027-06-30",
      "approved_by": "optional"
    }
  ],
  "hmac": "optional HMAC-SHA256 over the whole document"
}
```

- `fingerprint` (required) hashes rule/secret type + path + commit/blob identity + a hash of the matched secret. Line numbers are deliberately excluded: moving code does not invalidate an entry, while a *different* secret in the same file does (PEM identities cover the whole key block, not just its header). The `--json` envelope includes each finding's `fingerprint` (primary identity) and `fingerprints` (all equivalent identities, e.g. working-tree and blob) computed from the same inputs as apply-time matching, so entries can be generated directly from JSON output.
- `reason` and `expires` (`YYYY-MM-DD`) are mandatory. An entry missing either makes the whole baseline invalid.
- `path`/`rule` are optional cross-checks for reviewers. If present they must agree with the finding, otherwise the entry does not suppress.
- No wildcards or globs are accepted anywhere. An entry is an exact identity.
- The baseline document itself is scanned like any other file: a secret hidden in an extra field is still reported. Its own fingerprints are not mistakable for secrets, and the HMAC covers every field of the document, not just `entries`.

Semantics: a matching live entry keeps the finding visible but non-gating. In the JSON envelope it appears as an accepted item (`baseline_suppressed: true`, `accepted: true`, `original_severity`, and `severity: "INFO"` so the suite's default gate passes), is excluded from tokenwatch's severity summary, and produces a `N finding(s) suppressed by baseline` warning. It suppresses only that exact fingerprint. Expired entries stop suppressing and warn; entries that match nothing warn as stale so they can be pruned.

Security: the baseline is a repo file and therefore attacker-writable. Unsigned baselines that suppress findings produce a warning. Two authentication layers exist:

- **Ed25519 detached signature (preferred, TW-I7)** — `<baseline>.sig`, an OpenSSH signature over the exact file bytes, verified against a committed `allowed_signers` file. The private key never needs to reach CI.
- **HMAC-SHA256 (legacy/automation)** — the `hmac` field inside the document, keyed by `TOKENWATCH_STATE_KEY`. Anyone holding the key can recompute it, so it is weaker evidence.

### Ed25519 signatures (preferred)

```
tokenwatch sign .tokenwatch.baseline     # writes .tokenwatch.baseline.sig
tokenwatch sign .tokenwatch_state        # writes .tokenwatch_state.sig
```

`sign` uses `ssh-keygen` (namespace `file`) and never prints key material. `--key PATH` accepts a private key, or a `.pub` whose private key is held by ssh-agent; without `--key` the first of `~/.ssh/id_ed25519.pub`, `id_ecdsa.pub`, `id_rsa.pub` is used, so an agent-loaded key can sign without a key on disk.

Verification is automatic when a `.sig` sits next to a baseline or `.tokenwatch_state`. The trust anchor is resolved in this order: `--allowed-signers PATH`, `$TOKENWATCH_ALLOWED_SIGNERS`, then `.github/allowed_signers` in the repo if it exists. The identity defaults to the first principal in that file and can be overridden with `--signer-identity PRINCIPAL`. A typical `allowed_signers` line:

```
maintainer@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
```

Semantics (fail closed):

| Signature | `allowed_signers` | Result |
|---|---|---|
| present | configured | must verify, else the scan refuses (exit 2; a coverage-gap envelope under `--json`) |
| present | missing | refused — it cannot be verified |
| absent | configured | baseline: warning (refused with `--require-signature`); state: tampering (exit 1) |
| absent | missing | unchanged behavior (HMAC/unsigned warnings as before) |

For `.tokenwatch_state`, a missing signature next to a configured anchor is tampering, not a warning: deleting `.sig` must not downgrade the check. For baselines the tool warns by default for compatibility, and `--require-signature` turns that into a refusal.

The generated workflow enforces the durable path: when `.github/allowed_signers` exists, `init` writes the scan line as `... scan . --history --allowed-signers .github/allowed_signers --require-signature` and adds a `test -s .tokenwatch_state.sig` step. Removing either the flags or the signature is then detected as tampering, and the workflow no longer silently accepts unsigned baselines. Without an anchor the plain command is kept because verification is impossible.

If `ssh-keygen` is missing while a signature must be verified, the scan refuses with a clear message. A state signature that fails verification is treated like a tampered workflow (exit 1). HMAC stays fully supported for automation and legacy repos; when only the HMAC is present, tokenwatch warns that Ed25519 is preferred. When Ed25519 verifies, a leftover HMAC field is advisory: without `TOKENWATCH_STATE_KEY` it warns instead of refusing suppression.

`init` rewrites `.tokenwatch_state`, which invalidates its signature: re-sign it afterwards. The stale signature is removed (with a warning) on the next `init`, and any manual edit to a signed file makes verification fail until it is re-signed.

### Signing the baseline with HMAC (automation/legacy)

1. Generate a key and store it as a CI secret named `TOKENWATCH_STATE_KEY`:

   ```
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

2. Sign the baseline locally with the same value:

   ```
   TOKENWATCH_STATE_KEY=<key> python -c "from tokenwatch.baseline import sign_file; sign_file('.tokenwatch.baseline')"
   ```

3. Commit the signed baseline, and expose the secret to the scan step:

   ```yaml
   - name: run tokenwatch
     env:
       TOKENWATCH_STATE_KEY: ${{ secrets.TOKENWATCH_STATE_KEY }}
     run: tokenwatch scan . --history
   ```

Warning semantics:

- **Unsigned baseline that suppresses**: a warning is emitted, suppression still applies.
- **Signed, key present, HMAC valid**: verified silently.
- **Signed but `TOKENWATCH_STATE_KEY` is missing**: refused (fail closed) with a coverage-gap finding — unless a valid Ed25519 signature is present, in which case the HMAC is reported as unchecked (advisory) and suppression continues.
- **Signed but any field was edited** (entries, version, extra fields, the HMAC itself): refused with a coverage-gap finding.
- **Malformed or wildcard entries**: the file is rejected with a coverage-gap finding. **Duplicate fingerprints**: the duplicate is ignored with a warning and the first entry still applies. Expired entries stop suppressing and warn.

The same `TOKENWATCH_STATE_KEY` also authenticates the workflow hash in `.tokenwatch_state`, so one secret covers both. Rotate by re-running `sign_file` (and `init --force` for the workflow state) with the new key.

See `docs/baseline-examples/gossamer-suite.tokenwatch.baseline.json` for a real entry accepting a fake PEM fixture in gossamer-suite.

## Detection statistics (TW-I3)

`--stats` turns on per-detector counters so precision can be tuned from real runs instead of guesswork. It is opt-in: without the flag the output is exactly what it was before.

```
tokenwatch scan . --stats          # readable table after the findings
tokenwatch scan . --json --stats   # adds a top-level "stats" object to the envelope
tokenwatch report . --stats        # table + stats in the written report JSON
```

Each detector is keyed as `pattern:<label>` (one per pattern), `assignment`, `entropy`, `composite:<rule>` or `decoding`, and carries:

- `candidates` — items the detector examined (regex matches, quoted entropy candidates, pairing halves, decode outcomes),
- `reported` — findings that survived into the scan result,
- `accepted` — reported findings a baseline accepted (only non-zero with `--baseline`),
- `precision_proxy` — `accepted / reported`, or `null` when either side is zero,
- `rejections` — where the other candidates went, e.g. entropy's `path-like`, `uuid`, `checksum-context`, `single-character-class`, `below-threshold`; the assignment layer's placeholder/identifier/entropy reasons; `superseded-by-composite` and `deduped-line` for findings folded into a stronger one; decoding's `binary-payload`, `duplicate-content`, `no-finding`, `attempt-budget`.

The counters partition exactly: for every detector, `candidates == reported + sum(rejections)`. Each candidate ends in exactly one outcome, either a reported finding or a named rejection. A decode attempt that yields several findings counts one candidate per finding; one that yields none counts one candidate plus a rejection.

All work performed while rescanning decoded content is attributed to `decoding`; the inner pattern/assignment/composite layers do not increment their own counters in that scope, so a per-detector proxy is never inflated by work that is really decoding.

**`precision_proxy` is a proxy, not ground truth.** The numerator is baseline acceptance, which is a human review decision: a detector can only look as precise as its reviewers are honest. It is `null` (never `0.0`) until at least one finding has been accepted, because an unreviewed detector has no evidence against it. Use it to compare detectors across runs and to spot candidates that never get accepted, not as a correctness score.

Notes:

- The `stats` object is an additional top-level envelope property, which `finding-envelope.schema.json` permits (`additionalProperties: true`); no shared-schema change is needed.
- Counters are bounded: buckets exist only for detectors that did something, rejection reasons are fixed strings, and nothing stores matched text.
- History scans count each unique blob once (blobs are memoized by object id) while the history walker reports a repeated secret only once, so on `--history` runs `reported` can exceed the final finding list. Treat the proxy as a conservative lower bound there.
- `tests/fixtures/stats_corpus/` is a small labeled corpus (true/false positives per detector, assembled from fragments); `tests/test_stats.py` computes precision from it and pins the values, so a detector regression changes the numbers.

## Benchmark (TW-I6)

`tokenwatch/benchmark.py` measures the scanner against a labeled corpus:

```
python3 -m tokenwatch.benchmark CORPUS.jsonl [--limit N] [--json]
```

(zip layout: `python tokenwatch/benchmark.py CORPUS.jsonl`). The corpus is
JSONL, one record per line:

```json
{"text": "the text to scan", "label": "secret", "category": "api-key"}
```

- `text` is scanned exactly like a file's content.
- `label` is ground truth: `secret` or `benign`. JSON booleans are accepted
  too (`true` = secret, `false` = benign), matching SecretBench's boolean
  label column; `1`/`0` and `"true"`/`"false"` work as well.
- `category` is optional metadata (a SecretBench-style secret type); a
  non-string value is ignored. Extra fields are ignored, so a SecretBench
  export maps over by copying the file content into `text` and the label into
  `label`.
- Blank lines are ignored. Malformed lines (bad JSON, missing text, unknown
  label) are skipped with a warning and counted in the report; the warning
  names the line and the reason only, never a field value, since a malformed
  record may still hold a secret.

For each detector (the `--stats` keys: `pattern:<label>`, `assignment`,
`entropy`, `composite:<rule>`, `decoding`) and overall, a sample is a TP when
the detector fires on a `secret` sample, a FP when it fires on a `benign` one,
a FN when it does not fire on a secret, and a TN otherwise. The report carries
per-detector and overall precision/recall/F1 plus a confusion breakdown by
label, and `--json` also lists the flagged benign samples (`false_positives`,
with the detectors that fired) and the missed secret samples
(`false_negatives`) by line and category for triage -- never by text.
`--limit N` evaluates a bounded subset of a large corpus; lines after the
cutoff are not read, so the skipped count is partial.

The command exits `2` when the corpus cannot be read or has no usable samples
(empty or fully malformed), and `0` otherwise -- a benchmark that measured
nothing must not pass silently in CI.

Because the corpus is labeled per sample, not per span, a detector is credited
whenever it fires on a secret sample even if another detector produced the
finding a human would point at. Per-detector recall is measured against every
secret, so a narrow provider rule reads low by construction; overall (any
detector fires) is the scanner-level number. Detectors that never fire are
omitted, and a metric with a zero denominator is `null`, never `0.0`.

### Measured numbers

**SecretBench: not recorded here.** The real SecretBench dataset (97,479
labeled candidates from 818 public repositories) is distributed only through
Google BigQuery / Cloud Storage after contacting the authors and signing a
data protection agreement ([setu1421/SecretBench](https://github.com/setu1421/SecretBench)),
so it cannot be fetched by this checkout. Fill its row in by exporting the
dataset (see the mapping above) and running the documented command; nothing
from it is vendored in this repository.

**Synthetic fixture corpus** (fake credentials assembled at runtime from
fragments, so the repository's own self-scan stays clean; its two false
positives are a documented example AWS key and a JWT example, and its one
miss is a short header token, SECURITY.md L1):

| corpus | samples | precision | recall | F1 |
|--------|---------|-----------|--------|----|
| `tests/fixtures/secretbench` (synthetic) | 18 (10 secret / 8 benign) | 0.8182 | 0.9000 | 0.8571 |

Per detector (same run):

| detector | TP | FP | FN | precision | recall | F1 |
|----------|----|----|----|-----------|--------|----|
| overall | 9 | 2 | 1 | 0.8182 | 0.9000 | 0.8571 |
| assignment | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| composite:AWS Access Key Pair | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| composite:GitHub Token Pair | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| decoding | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| entropy | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| pattern:AWS Access Key ID | 1 | 1 | 9 | 0.5000 | 0.1000 | 0.1667 |
| pattern:Database Connection String | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| pattern:JWT Structure | 0 | 1 | 10 | 0.0000 | 0.0000 | 0.0000 |
| pattern:PEM Private Key Header | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |
| pattern:Stripe Live Secret Key | 1 | 0 | 9 | 1.0000 | 0.1000 | 0.1818 |

Reproduced on 2026-12-22 with:

```
python3 tests/fixtures/secretbench/assemble.py /tmp/secretbench-mini.jsonl
python3 -m tokenwatch.benchmark /tmp/secretbench-mini.jsonl
```

The fixture numbers are pinned by `tests/test_benchmark.py`, so a detection
change moves them.

## Detection ruleset (TW-I5)

Pattern rules are declarative data, not code: `tokenwatch/rules/core.json`
holds tokenwatch's original table and `tokenwatch/rules/curated.json` holds
rules adapted from the maintained [gitleaks](https://github.com/gitleaks/gitleaks)
catalog (`master` at `5f6ec56`, MIT). Per-rule provenance, the upstream
revision and the license note are in
[tokenwatch/rules/PROVENANCE.md](tokenwatch/rules/PROVENANCE.md). Both files
are validated and compiled when tokenwatch starts.

Each rule has an `id`, `label`, `regex`, `severity`, `source`, and optional
`keywords` and `allowlist`:

- **Keyword gating** — when `keywords` is set, a match only counts if one of
  the words appears within 64 characters of it (case-insensitive). The Twilio
  rule needs `twilio` nearby because `SK` + 32 hex is otherwise just noise.
- **Per-rule allowlist** — reviewed exceptions, either exact values or
  anchored regexes, each with a mandatory `reason`. A match that hits the
  allowlist is dropped; with `--stats` it is counted under that rule as an
  `allowlisted` rejection (a gated-out match is `keyword-missing`). Regex
  entries must match the whole matched text (`fullmatch`), so an entry never
  suppresses a substring or a longer value; a deliberately broad regex is
  still a broad suppression and is reviewed as such.

Validation is strict and fails closed: wrong types, unknown fields,
duplicate ids or labels (stats keys are label-based), a regex that does not
compile, over-long fields, or more than 256 rules abort with a clear
`RuleDataError` instead of scanning with a partial ruleset.

```
tokenwatch rules          # table: id, severity, source, label
tokenwatch rules --json   # same data as JSON; no regex internals
```

Rules are trusted configuration, not scanned input. Every pattern is
length-capped and the curated additions use short, anchored shapes with
bounded repetition; keyword windows and allowlist checks are bounded too.
Python's `re` engine has no timeout, so ReDoS is a review concern for new
rules rather than something validation can prove away.

## Online verification (TW-I4) — opt-in, sends secrets

> **Warning:** `verify-online` sends every detected credential to its issuer
> over the network. Only run it on a machine and network you trust, and only
> for credentials you own or are authorized to test. It never runs implicitly:
> both the command and `--yes` are required.

`scan`/`report`/`verify` are purely local. `verify-online` is the one command
that talks to the network:

```
tokenwatch verify-online . --yes
```

It reuses the normal working-tree scan to find candidates (`.tokenwatchignore`
and `# tokenwatch: ignore` apply), then asks each credential's issuer whether
it is live:

| Provider | Endpoint | Check |
|----------|----------|-------|
| GitHub tokens | `GET https://api.github.com/user` | read-only identity call |
| Slack tokens | `POST https://slack.com/api/auth.test` | token validity |
| Stripe live keys | `GET https://api.stripe.com/v1/balance` | read-only balance call |

- **Working tree only.** `--history` is not supported (argparse rejects it):
  old history blobs would multiply the secrets sent over the wire.
- Each unique secret is checked once. `--max-checks` (default 50) caps the
  requests per run and `--timeout` (default 10 s) bounds each socket operation
  (connect/read), not total wall-clock time: DNS resolution is not bounded by
  it.
- A secret is only ever sent to its issuer's documented endpoint over HTTPS.
  Redirects are refused and environment proxies are ignored, so a secret
  cannot be routed to another host.
- Output is redacted: the raw secret is never printed or logged, and
  issuer-supplied text is either allowlisted or scrubbed.
- Results are `valid`, `invalid`, `unknown` or `error`. Credential types with
  no online check are `unknown` and are never sent.
- Inline `# tokenwatch: ignore` and `.tokenwatchignore` apply, exactly as in a
  normal scan. Baselines are **not** applied: a finding accepted by
  `.tokenwatch.baseline` is still checked. Acceptance hides it from the gate,
  it does not prove the credential is dead.
- Exit codes: `1` if any credential is `invalid` (like a finding), `0`
  otherwise (`unknown`/`error` do not gate), `2` if `--yes` is missing or the
  path is unusable.

Adding a provider is one entry in the `PROVIDERS` table in
`tokenwatch/verify_online.py` (endpoint, labels, token patterns, check
function).

## What gets skipped

tokenwatch automatically skips files and directories that produce noise rather than signal:

**Directories:** `.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `dist`, `build`, `.tox`, `.mypy_cache`, `.pytest_cache`, `vendor`, `target`

**Binary extensions:** image, audio, video, archive, compiled, and font formats, and database files (`.db`, `.sqlite`, `.sqlite3`)

**Minified and bundled assets:** only files with a bundled-asset extension (`.js`, `.mjs`, `.cjs`, `.css`, `.map`) whose names contain `.min.`, `.bundle.`, or `.chunk.` are skipped. A `.dev.`/`.prod.` name segment no longer hides configuration files such as `secrets.dev.yaml`.

**Binary content:** every file's first 8 KB is sniffed for null bytes and skipped if found (not just extensionless files).

**Non-regular files:** symlinks are not followed, and FIFOs/sockets/devices are skipped (opened with `O_NOFOLLOW`/`O_NONBLOCK` where available) so a scan can never hang on a pipe or escape the scan root.

**Oversized files:** anything over 5 MB is skipped and reported as a coverage-gap finding rather than silently dropped.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Clean — no findings; if a workflow exists it is intact (a *missing* workflow is only a warning, see below) |
| 1 | Findings present, or workflow/state tamper detected |
| 2 | Invalid invocation or environment error (bad path, git missing, unparseable arguments, unexpected crash, a baseline signature that cannot be verified) |

Under `--json`, even error paths print a valid finding envelope (the failure is a `scan-coverage-gap` finding with `non_scored: true` plus a warning), so a CI consumer always has JSON to parse.

A missing `.github/workflows/tokenwatch.yml` is reported as a warning ("CI gate is not configured") but does not fail the scan: nothing was tampered with, there is simply no gate yet. Run `tokenwatch init` to create it. Once a workflow exists, any modification or weakening is exit 1.

## Scope

tokenwatch deliberately does not:

- Watch a repository live or continuously
- Rotate or revoke leaked secrets automatically
- Make any network calls during `scan`, `report` or `verify` — all analysis is local, reading only from the filesystem and the local `.git` directory. The single exception is the explicit `verify-online --yes` command, which sends detected credentials to their issuer (see [Online verification](#online-verification-tw-i4--opt-in-sends-secrets))

## Development

```
python -m pip install -e ".[dev]"
python -m pytest
python -m build
```

See [CHANGELOG.md](CHANGELOG.md) for the release history and the release steps.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
