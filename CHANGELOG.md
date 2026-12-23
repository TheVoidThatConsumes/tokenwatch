# Changelog

All notable changes to tokenwatch are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/), versions follow
[Semantic Versioning](https://semver.org/).

## [0.9.0] — 2026-12-23

### Added

- **TW-I1**: recursive decoding layer. base64 (standard, URL-safe and
  wrapped/MIME blocks), hex and percent-encoded runs are decoded and
  rescanned by the pattern/assignment layers, up to 3 levels deep. Entropy
  is not re-run on decoded content. Bounded (document-order attempt budget,
  candidates, decoded bytes, depth, emitted findings); mostly-binary decodes
  contribute only printable runs; findings are attributed to the outer line
  and labeled with the decode chain. Negligible runtime cost on real repos
  (1 MiB adversarial inputs stay well under a second).
- **TW-I2**: composite pairing. Two related signals that are only conclusive
  together become one finding: an AWS access key ID plus a 40-char
  `aws_secret_access_key` value (`AWS Access Key Pair`), and a GitHub token
  plus GitHub-context use such as `GITHUB_TOKEN=...` or an `Authorization`
  header (`GitHub Token Pair`). Only the exact half findings are superseded
  (span-based), so unrelated secrets on the same line survive; weaker
  assignment/entropy hits on both halves' lines are deduped per line, and a
  decoded lone half of a reported pair is not reported again. Pairing is
  proximity-bounded (5 lines, inclusive), capped per file, and deduped by
  identity so a pair is never reported twice. The identity hash covers the
  whole of both halves (including chars past position 40 of an over-long AWS
  secret), so a baseline binds to the whole pair, while formatting changes
  to the context do not change it. Pairing is nearest-half in line order, so
  reordering lines can re-pair halves and change a pair's fingerprint.
  Standalone tokens and lone key IDs keep their existing detections.
- **TW-I3**: opt-in detection statistics. `scan --stats` and
  `report --stats` collect per-detector counters (candidates examined,
  findings reported, findings accepted by the baseline) plus rejection
  reasons for the pattern/assignment/entropy/composite/decoding layers, and
  print a readable summary. With `--json` the same data is added as a
  top-level `stats` object (the shared envelope schema allows additional
  top-level properties, and failure envelopes carry it too); without the
  flag the output is unchanged. Counters partition exactly:
  `candidates == reported + sum(rejections)` per detector, and decoded-content
  work is attributed only to `decoding`. The `precision_proxy` field is
  `accepted / reported`, `null` until a finding is accepted, and is
  documented as a proxy, since acceptance is human baseline review, not
  ground truth. Collection is bounded (fixed detector/rejection keys, no
  matched text). A labeled fixture corpus (`tests/fixtures/stats_corpus/`)
  pins per-detector precision in `tests/test_stats.py`.
- **TW-I4**: opt-in online verification. `verify-online <path> --yes` checks
  whether detected GitHub tokens, Slack tokens and Stripe live keys are live
  by calling their issuer (`GET api.github.com/user`,
  `POST slack.com/api/auth.test`, `GET api.stripe.com/v1/balance`). It never
  runs implicitly (the command and `--yes` are both required), scans the
  working tree only (`--history` is not supported), and sends each secret only
  to its documented issuer endpoint over HTTPS with redirects refused and
  environment proxies disabled. Requests have a timeout, unique secrets are
  checked once, `--max-checks` caps a run, and secrets are never printed or
  logged (redacted output only). Results are valid/invalid/unknown/error; the
  exit code is 1 when any credential is invalid and 0 otherwise. Providers are
  one small table, so adding one is a single entry. Stdlib only (urllib), and
  the module is imported lazily so the offline scan path is unchanged.
- **TW-I5**: declarative ruleset with per-rule allowlists. The pattern table
  moved out of code into `tokenwatch/rules/*.json`: rule id, label, regex,
  severity, optional keyword context, optional allowlist entries (exact value
  or whole-match `fullmatch` regex, each with a mandatory reason) and a
  provenance source.
  The ruleset is validated strictly and compiled at import; duplicate ids or
  labels, malformed regexes, wrong types, unknown fields, over-long fields and
  more than 256 rules fail closed with a clear `RuleDataError` instead of
  scanning with a partial ruleset. It was broadened with 15 curated rules
  adapted from the gitleaks default configuration (MIT; pinned revision in
  `tokenwatch/rules/PROVENANCE.md`): Age, Anthropic, Databricks,
  DigitalOcean, GitLab PAT, npm, PyPI, SendGrid, Shopify, Square, HashiCorp
  Vault, Postman, Sentry, Slack webhook and context-gated Twilio keys.
  Matches that hit a rule allowlist are dropped and counted as an
  `allowlisted` rejection under `--stats`; keyword-gated rules count
  `keyword-missing`. The new `tokenwatch rules [--json]` command lists
  id/label/severity/source (never regex internals) and re-validates the
  on-disk data. Every existing detection and test is preserved.
- **TW-I6**: benchmark harness. `python3 -m tokenwatch.benchmark CORPUS.jsonl`
  evaluates the scanner against a labeled JSONL corpus (`text`,
  `label` secret/benign, optional `category`; SecretBench-compatible,
  including its boolean label column), computing per-detector and overall
  precision/recall/F1 plus a confusion breakdown by label. Malformed lines
  are skipped with a warning (their text is never echoed), an empty or fully
  malformed corpus reports `null` metrics and exits 2, `--limit` bounds a
  large corpus and `--json` emits the report machine-readably (including
  false-positive/false-negative sample identities for triage). A synthetic
  fixture corpus
  (`tests/fixtures/secretbench/`, assembled at runtime from fragments, no real
  secrets) is pinned by `tests/test_benchmark.py`, and the measured numbers
  are in the README. SecretBench itself is access-gated, so its numbers must
  be produced by running the documented command on an export.
- **TW-I7**: Ed25519 detached signatures for baselines and state. New
  `tokenwatch sign <file> [--key PATH]` creates `<file>.sig` with OpenSSH
  ssh-keygen (namespace `file`; a `.pub` key or no `--key` uses ssh-agent), so
  there is still no Python crypto dependency and key material is never
  printed. `.tokenwatch.baseline.sig` and `.tokenwatch_state.sig` are
  auto-detected and verified on scan against `--allowed-signers` /
  `TOKENWATCH_ALLOWED_SIGNERS` / `.github/allowed_signers`, with the principal
  from `--signer-identity` (default: the first principal in the file). The
  signed file is read once with a hard bound (the verified bytes are the
  parsed/applied bytes), argv is fixed (no shell), and the subprocess has a
  timeout. Signature paths are checked with lstat, so a broken symlink or a
  directory is refused instead of being mistaken for an absent signature.
  A present-but-unverifiable signature refuses the scan (exit 2 with a
  coverage-gap envelope under `--json` for baselines; state signature
  failures are tampering, exit 1), a present signature with no trust anchor
  is refused, and a missing signature with a configured anchor is tampering
  for state and a warning for baselines. New `--require-signature` makes an
  unsigned baseline a refusal, and `init` now generates a strict workflow
  (`--allowed-signers .github/allowed_signers --require-signature` plus a
  `test -s .tokenwatch_state.sig` step) whenever the repo has an anchor, so
  deleting a signature cannot downgrade CI. HMAC remains fully supported for
  automation and legacy repos and warns that Ed25519 is preferred when it is
  the only authentication; a verified Ed25519 signature makes an uncheckable
  HMAC field advisory instead of refusing suppression. `init` drops a stale
  state signature with a warning.

## [0.8.1] — 2026-12-22

### Fixed

- **TW-29**: baseline entries generated from `--json` output now match at
  apply time for every finding type, not just PEM. Envelope findings carry
  `fingerprint` and `fingerprints` computed from the same identity inputs
  used by apply-time matching (rule, path, blob/commit identity, full-secret
  hash), so `finding_fingerprint()` on a JSON finding reproduces the
  apply-time identity. A generic-secret false positive (the fetch
  `credentials` option `same-origin`) now round-trips: scan → copy
  fingerprint → re-scan with
  `--baseline` → accepted.
- Re-applying a baseline to already-accepted output no longer warns that the
  matching entry is "stale, prune it"; already-accepted findings are counted
  as matched instead of double-counted.

## [0.8.0] — 2026-12-22

Security hardening release from a full adversarial audit (TW-01 … TW-26).

### Fixed

- **Root commit was never scanned** (TW-01): `diff-tree` now runs with
  `--root`, so secrets in a repository's first commit are found.
- **Crash paths emitted no JSON envelope** (TW-02): `--json` always prints a
  valid envelope; errors become a `scan-coverage-gap` finding (`non_scored`)
  plus a warning, and exit 2. Empty repos, missing git, bad paths and
  malformed state no longer produce tracebacks or empty stdout.
- **A scanned repo could hide itself** (TW-03): ignore patterns that exclude
  paths present in git history now produce a gate-failing coverage gap unless
  `--allow-ignored-history` is passed explicitly.
- **Quoted/unicode paths and merge-only content were skipped** (TW-04): paths
  are read NUL-delimited (`-z`), merges are diffed against their first parent,
  and an unreadable blob is a coverage gap instead of silence.
- **Tamper detection was bypassable** (TW-05): the scan step must be the exact
  command (no `|| true`), missing/invalid state is tampering instead of a
  silent re-baseline, and an optional `TOKENWATCH_STATE_KEY` enables HMAC
  authentication of the workflow. Key handling is documented in the README.
- **Scanning mutated the target repo** (TW-06): `scan`/`report` are read-only;
  workflow/state generation happens only in `init` (or explicit
  `scan --init-workflow`). Write failures are warnings.
- **Entropy blind spots** (TW-07): added `github_pat_`, Stripe live keys and
  unquoted keyword assignments; alphabet- and length-aware entropy threshold,
  candidates up to 512 chars, minimum length 12.
- **Filename exclusions hid real secrets** (TW-08): `.dev.`/`.prod.` no longer
  skip configuration files; minified skipping is restricted to JS/CSS bundle
  extensions; oversized skips are reported as coverage gaps.
- **Misleading path handling** (TW-09): nonexistent or non-directory targets
  exit 2 with a clear message (under `--json`, with an envelope).
- **FIFO hangs and symlink escapes** (TW-10): only regular files are opened,
  with `O_NOFOLLOW`/`O_NONBLOCK`; file symlinks are not followed.
- **Packaging** (TW-11): `setuptools>=77` for PEP 639 license metadata; wheel
  build/install is exercised in CI.
- **History scope leaked outside the requested path** (TW-12): history paths
  are filtered to the scanned subtree and rebased so history and working-tree
  findings share one path base.
- **Performance** (TW-13): one `git cat-file --batch` process, blob
  memoization by object id, streaming oversized blobs, and a soft timeout that
  emits a coverage-gap finding instead of letting the suite kill the scan.
- **Concurrent report runs collided / non-atomic state** (TW-14): unique
  filenames (timestamp + pid + random) and `os.replace`-based atomic writes.
- **Support matrix and docs drift** (TW-15): requires Python >= 3.10 with
  classifiers 3.10–3.14, exit code 2 documented, version never reports
  "unknown" from a source checkout.
- **Redaction exposed too much** (TW-16): proportional mask keeping at most
  25% of a secret.
- **Generated workflow hygiene** (TW-17): pinned install, `permissions:
  contents: read`, quoted entrypoint.
- **Vacuous self-scan** (TW-18): tokenwatch's own source is no longer ignored,
  and `.tokenwatch_state` is no longer gitignored while the README says to
  commit it.
- **History/working-tree filters differed** (TW-19): both use the same path
  filters, binary sniffing, size limit and decode policy.
- **Locale-dependent encoding / lossy hashing** (TW-20): explicit
  `utf-8-sig` + replacement decoding everywhere; `hash_file` hashes raw bytes.
- **Repo hygiene** (TW-21): stale `.pytest_cache` removed, `.pytest_cache/`
  ignored, CHANGELOG and release steps added.

### Follow-up verification (TW-22 … TW-25)

- **Commit listing failures looked like an empty repo** (TW-22): `list_commits`
  now returns `[]` only when the repository genuinely has no commits. A
  timeout, or an unborn HEAD while other refs hold commits, raises and is
  surfaced as a `non_scored` "History could not be listed" coverage gap
  (exit non-zero), instead of a silent clean pass.
- **Entropy false positives on ordinary code** (TW-23): generic quoted
  candidates must again be at least 20 characters, plain words/identifiers
  without digits or secret symbols are ignored, camelCase/dotted identifiers
  are skipped, and hex values in checksum/digest/etag/commit context are not
  reported. `github_pat_`, Stripe keys, unquoted assignments and 64-hex
  secrets are still detected.
- **argparse usage errors left `--json` stdout empty** (TW-24): a usage error
  now still prints a valid envelope to stdout (exit 2) before argparse's
  stderr message.
- **README exit-0 claim** (TW-25): corrected to match behavior — a missing
  workflow is a warning, not a failure; only a present-but-modified workflow
  is tampering.

### Baselines (TW-26)

- **Added a findings baseline/allowlist**: `--baseline PATH` on `scan`
  (and `report`), defaulting to `.tokenwatch.baseline` in the scanned path
  when present. Versioned JSON entries require a stable fingerprint
  (rule/secret type + path + commit/blob identity + secret hash, never line
  numbers), a reason, and an expiry date. Matching findings stay visible as
  accepted items but do not gate; a new secret in the same file still fails;
  expired/stale entries warn; wildcard or malformed entries fail closed;
  optional HMAC-SHA256 signing uses `TOKENWATCH_STATE_KEY` and covers the
  whole baseline document (entries plus every other field). The baseline
  document is scanned like any other file, so a secret hidden in it is still
  reported. Documented in the README with a real gossamer-suite example under
  `docs/baseline-examples/`.

### Baseline verification follow-ups (TW-27, TW-28)

- **Baseline was a scan blind spot** (TW-27): the baseline document is no
  longer excluded from tree/history scans, so a secret hidden in any field is
  reported like in any other file. The HMAC now covers the canonicalized
  whole document (entries plus every other field), and a tampered extra field
  fails closed. `hmac` values are recognized as MAC metadata rather than
  high-entropy secrets.
- **Distinct PEMs sharing a header were indistinguishable** (TW-28): the
  stable match hash for PEM findings now covers the whole key block (header
  through footer), so two different keys with the same header have different
  fingerprints. The displayed match remains the redacted header.

### Documentation (R5)

- Added `SECURITY.md` with the reviewed **detection limits**: generic quoted
  tokens under 20 chars (assignment context only), 20+ mixed-case letter-only
  values filtered as identifiers, hex in checksum/digest/etag/commit context
  skipped, and `hmac`/`hash` metadata treated as a digest. Each entry records
  why it exists, what an attacker could exploit, the compensating layers, and
  the regression test that pins it (`tests/test_detection_limits.py`).
- README now documents the baseline signing workflow for CI
  (`TOKENWATCH_STATE_KEY` + `sign_file`) including unsigned/signed warning and
  fail-closed semantics.
- Corrected the README duplicate-baseline-entry semantics (ignored with a
  warning; the first entry still suppresses, no coverage gap -- now pinned by
  a test) and tightened SECURITY.md L2 to the real filter: no digit and none
  of `+=$`, including separator-only `_ - / .` values.

### Added

- A real `pytest` suite under `tests/` covering every fix above.
- GitHub Actions CI (`.github/workflows/tests.yml`) running the suite on
  Python 3.10–3.14 plus a wheel build/install smoke test.

### Notes

- Commit `2b54cda`'s message ("Remove file_walker, history_walker, main,
  scanner_core modules…") is misleading: it was a restructuring commit and
  the modules were restored afterwards. Git history is not rewritten; this
  note is the correction of record.
- The `.tokenwatch_state` file is now meant to be committed (it is the tamper
  baseline). It was previously gitignored while the README told users to
  commit it.

## [0.7.1] and earlier

See the git history.
