# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security
Advisories on this repository rather than a public issue. Include the
tokenwatch version, the command you ran, and a minimal reproduction (use
dummy credentials, never a real secret).

## Detection limits

tokenwatch is a heuristic secret scanner: it maximizes recall on known
credential shapes while keeping false positives low enough that the output is
actionable. The tradeoffs below are deliberate and reviewed. Each one lists
why it exists, what an attacker could exploit, the layers that compensate, and
the regression test that pins the current behavior. Changing any of them must
be an explicit decision: update this section and its test together.

Detection quality is measurable: `python3 -m tokenwatch.benchmark CORPUS.jsonl`
(TW-I6) reports per-detector and overall precision/recall/F1 against a labeled
corpus, and the synthetic fixture corpus in `tests/fixtures/secretbench` pins
the current numbers. The limits below are the tradeoffs those numbers reflect.

| ID | Limit | Pinned by |
|----|-------|-----------|
| L1 | Generic quoted tokens shorter than 20 chars are only caught in assignment context | `test_short_quoted_token_is_only_caught_in_assignment_context` |
| L2 | Values with no digit and none of `+=$` (including separator-only `_ - / .`) are filtered as identifiers | `test_all_letter_mixed_case_value_is_treated_as_identifier` |
| L3 | Hex values in checksum/digest/etag/commit context are skipped by the entropy layer | `test_hex_in_digest_context_is_skipped_but_assignment_still_catches` |
| L4 | `hmac`/`hash` metadata is treated as a digest | `test_hmac_metadata_is_treated_as_digest` |
| L5 | Context-gated rules only report when a keyword appears within 64 chars of the match | `test_keyword_gating_requires_context_near_the_match` |

### L1. Generic quoted tokens shorter than 20 characters

**Behavior:** the generic entropy layer only considers quoted candidates of at
least 20 characters (`MIN_CANDIDATE_LEN`). Shorter values are still caught when
they appear in an assignment to a secret-named field (`password`, `token`,
`secret`, `api_key`, `private_key`, ...), by a known-provider pattern, or not at
all.

**Why it exists:** entropy over short strings is statistically meaningless
(the maximum is `log2(length)` bits/char), so a 12-character random token is
indistinguishable from a 12-character identifier. Lowering the floor produced
false positives on ordinary code (TW-23).

**What an attacker could exploit:** a short internal token stored as a bare
quoted literal that is not assigned to a recognized keyword, e.g.
`headers = {"X-Auth": "AbCd1234EfGh5678"}`, is not reported.

**Compensating layers:** known-provider patterns (AWS, GitHub, Stripe, Slack,
JWT, PEM, database DSNs, GitLab), assignment-context detection for
secret-named fields, and manual review of diffs.

**Pinned by:** `tests/test_detection_limits.py::test_short_quoted_token_is_only_caught_in_assignment_context`
(plus `test_twenty_char_boundary_is_scanned` for the boundary).

### L2. No-digit values without `+=$` (including separators)

**Behavior:** a quoted candidate of at least 20 characters that contains no
digit and none of the characters `+`, `=` or `$` is treated as a
word/identifier and skipped by the entropy layer. That includes values made
only of letters *and* values built from letters plus separators such as `_`,
`-`, `/` or `.` (e.g. `America/Los_Angeles_County`). The same no-digit
camelCase rule applies in assignment context. Once a digit or one of `+=$`
appears, the value is scored normally.

**Why it exists:** camelCase class and symbol names, header names, dotted
module paths and slash-separated hostnames dominate real source code, and
without this filter the alphabet-aware threshold flags them constantly.

**What an attacker could exploit:** a secret with no digit and no `+=$`
character (an all-letter passphrase, or base64 output that happens to contain
none of those, though base64 padding `=` usually saves it) is missed unless it
matches a provider pattern or is assigned to a secret-named field (and is not
camelCase-shaped).

**Compensating layers:** known-provider patterns, assignment context for
non-camelCase values, entropy scoring as soon as a digit/symbol of `+=$` is
present, and baselines for reviewed exceptions.

**Pinned by:** `tests/test_detection_limits.py::test_all_letter_mixed_case_value_is_treated_as_identifier`
and `::test_camel_case_assignment_is_treated_as_identifier`.

### L3. Hex values in checksum/digest/etag/commit context

**Behavior:** a hex candidate is skipped by the entropy layer when the 48
characters before it end in a digest-ish word: `sha*`, `md5`, `checksum`,
`digest`, `hash`, `integrity`, `etag`, `fingerprint`, or `commit`.

**Why it exists:** a 40/64-hex checksum is statistically identical to a hex
secret. Context is the only signal that distinguishes them, and reporting
every git commit id, ETag and integrity hash makes the scanner unusable.

**What an attacker could exploit:** naming a variable or JSON field `commit`,
`hash`, `etag`, `integrity`, `digest`, `fingerprint`, `md5` or `sha*` hides a
real hex secret from the entropy layer.

**Compensating layers:** assignment-context detection still fires for
secret-named variables (`token`, `password`, ...) regardless of the digest
context, known-provider patterns, and baselines for accepted findings after
review.

**Pinned by:** `tests/test_detection_limits.py::test_hex_in_digest_context_is_skipped_but_assignment_still_catches`.

### L4. `hmac`/`hash` metadata treated as a digest

**Behavior:** the digest-context list includes `hmac`, so a 64-hex HMAC value
is not reported as a high-entropy secret.

**Why it exists:** every signed baseline carries an HMAC, and `hash = "..."` /
`integrity = "..."` fields are pervasive in lockfiles and manifests. Reporting
them as secrets would make signed baselines permanently noisy.

**What an attacker could exploit:** hide a hex secret in a field named `hmac`
or `hash`. For baseline files specifically this does not bypass anything: a
fake `hmac` cannot authenticate (verification fails closed), a malformed one is
rejected, and any signed field that changes invalidates the HMAC.

**Compensating layers:** HMAC authentication of baselines (whole-document
signature with `TOKENWATCH_STATE_KEY`), assignment-context detection,
provider patterns, and baseline review.

**Pinned by:** `tests/test_detection_limits.py::test_hmac_metadata_is_treated_as_digest`
and `tests/test_baseline.py::test_signed_baseline_verifies_and_tamper_fails`.

### L5. Context-gated rules require a nearby keyword

**Behavior:** a rule that declares `keywords` (TW-I5; currently only
`twilio-api-key`) reports a regex match only when one of its keywords appears
within 64 characters of the match, case-insensitively. The Twilio rule matches
`SK` followed by 32 hex characters, which on its own is far too generic, so it
requires `twilio` nearby.

**Why it exists:** without context, `SK` + 32 hex collides with ordinary
identifiers, hashes and test data. A bounded keyword window is the cheapest
way to require provider context without an entropy threshold per rule.

**What an attacker could exploit:** a real Twilio key pasted in a file that
never mentions "twilio" within the window is not reported by that rule.

**Compensating layers:** assignment-context detection for secret-named
fields, entropy scoring, the other provider patterns, and baseline review of
anything reported.

**Pinned by:** `tests/test_ruleset.py::test_keyword_gating_requires_context_near_the_match`
and `::test_keyword_window_is_bounded`.

## Baseline and state signatures

Baselines and `.tokenwatch_state` are ordinary repo files and therefore
attacker-writable. Two authentication layers exist, both fail closed on any
authentication failure:

- **Ed25519 detached signatures (primary, TW-I7).** `.tokenwatch.baseline.sig`
  and `.tokenwatch_state.sig` are OpenSSH signatures (namespace `file`) over
  the exact file bytes, verified with `ssh-keygen -Y verify` against a
  committed allowed_signers file (`--allowed-signers`,
  `TOKENWATCH_ALLOWED_SIGNERS`, or `.github/allowed_signers`). The signed file
  is read once with a hard size bound (the verified bytes are the bytes that
  are parsed and applied), argv is fixed (no shell), and the subprocess has a
  timeout. Signature paths are checked with lstat: a broken symlink or a
  directory is refused, never treated as an absent signature. A signature
  that is present but cannot be verified (wrong identity, modified bytes,
  missing trust anchor, missing ssh-keygen) refuses the scan: nothing is
  suppressed. For state, a missing signature with a configured trust anchor
  is tampering (exit 1) so deleting `.sig` cannot downgrade the check; for
  baselines it warns by default and `--require-signature` refuses it. The
  generated workflow enforces this whenever the repo has an anchor.
- **HMAC-SHA256 (legacy/automation).** `TOKENWATCH_STATE_KEY` authenticates
  the baseline document and the workflow hash in state. It remains fully
  supported, and HMAC-only files warn that Ed25519 is preferred, because
  anyone holding the symmetric key can recompute the HMAC. When Ed25519 has
  verified, an uncheckable HMAC field is advisory (warning), not a refusal.

Residual risk: allowed_signers is itself a repo file. An attacker who can
rewrite both the signed file and the trust anchor can substitute their own
key, so the anchor's integrity depends on branch protection / required
review, exactly like the workflow hash. An Ed25519 signature proves a file was
signed by a key listed in the anchor -- not that the anchor is honest. HMAC
keys must never be committed; after key loss or rotation, re-sign the files.

## Ruleset data

Detection rules are declarative data (`tokenwatch/rules/*.json`), validated
strictly at startup: types, unique ids and labels, compilable regexes, bounded
field lengths and a cap of 256 rules. Invalid data fails closed rather than
scanning with a partial ruleset. Per-rule allowlists are reviewed exceptions
that require a mandatory reason and are matched exactly or by *fullmatch*
regex, so an entry never suppresses a substring or a longer value (a
deliberately broad regex is still a broad suppression and is reviewed as
such). Third-party rule provenance (source, revision, license) is recorded in
`tokenwatch/rules/PROVENANCE.md`; ReDoS considerations for rule regexes are
documented there too.
