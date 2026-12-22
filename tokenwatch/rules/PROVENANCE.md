# Ruleset provenance

tokenwatch's pattern rules are declarative data under `tokenwatch/rules/`.
This document records where each rule file comes from, which upstream
revision was used, and under which license the material is redistributed.

## `core.json` — tokenwatch's own rules

- Source: tokenwatch's historical `PATTERNS` table in `scanner_core.py`
  (tokenwatch 0.8.1 and earlier).
- License: Apache-2.0 (this repository). No third-party material.

## `curated.json` — rules adapted from gitleaks

- Source: the default gitleaks configuration,
  <https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml>
- Upstream project: <https://github.com/gitleaks/gitleaks>
- Revision used: `master` at commit
  `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`, retrieved 2026-12-22.
  The configuration declares `minVersion = "v8.25.0"`. That release is an
  annotated tag: tag object `e56710b13786f0227909bdd32aa0888d8b383436`
  points to commit `4451b455f3d6757985070ac244097acec4af74bb`.
- License: MIT. Copyright (c) 2019 Zachary Rice. The full license text is
  bundled at `tokenwatch/rules/LICENSE.gitleaks` (and ships with the
  package); the MIT permission notice applies to the adapted patterns.
- Adaptation: tokenwatch takes only the regular expression shapes (and,
  where noted, the upstream keyword idea). It does not copy gitleaks'
  entropy thresholds, secret groups, path filters or its global allowlist;
  tokenwatch has its own entropy layer, redaction, allowlist format and
  keyword gating. Patterns are shortened, anchored, or have their
  alternatives narrowed where that keeps them bounded and reduces false
  positives. Character classes are ASCII-explicit (`[A-Za-z0-9_]` instead of
  `\w`): Go's `\w` is ASCII while Python's is Unicode by default, so the
  upstream shape is preserved rather than widened. Rule labels are
  tokenwatch's own.

| tokenwatch rule id | gitleaks rule id | Adaptation |
|---|---|---|
| `age-secret-key` | `age-secret-key` | same bounded bech32 shape, `\b` anchors |
| `anthropic-api-key` | `anthropic-api-key` | same fixed-length shape |
| `databricks-api-token` | `databricks-api-token` | same bounded shape, `\b` anchors |
| `digitalocean-pat` | `digitalocean-pat` | same bounded shape, `\b` anchors |
| `gitlab-pat` | `gitlab-pat` | same bounded shape |
| `npm-access-token` | `npm-access-token` | same bounded shape |
| `pypi-upload-token` | `pypi-upload-token` | trailing run capped at 100 chars (upstream allows 1000) |
| `sendgrid-api-token` | `sendgrid-api-token` | split into two bounded segments around the dot |
| `shopify-access-token` | `shopify-access-token` | same bounded shape |
| `square-access-token` | `square-access-token` | only the `sq0atp-` alternative (the bare `EAAA` alternative is too generic) |
| `vault-service-token` | `vault-service-token` | only the `hvs.` alternative (the bare `s.` alternative is too generic) |
| `postman-api-token` | `postman-api-token` | same bounded shape |
| `sentry-user-token` | `sentry-user-token` | same bounded shape |
| `slack-webhook-url` | `slack-webhook-url` | same bounded base64-ish run |
| `twilio-api-key` | `twilio-api-key` | keyword changed from upstream's `sk` to `twilio`, which is what actually identifies the provider |

## ReDoS considerations

Python's `re` engine is backtracking and has no per-match timeout, so a
badly written pattern applied to attacker-controlled file content can
become a denial of service. The ruleset is designed around that:

- **Rules are trusted data, scanned input is not.** Rule files ship with
  the installation (or are supplied by the operator); repository content is
  the untrusted input the regexes run against.
- **Bounded by construction.** Every rule regex is length-capped at 1024
  characters, and the loader rejects anything longer. New rules use short,
  anchored shapes with explicit repetition bounds (`{n}`, `{n,m}`) over
  simple character classes; no new rule contains nested unbounded
  quantifiers such as `(.*)+`.
- **Keyword gating is O(1) per match.** The context window is at most
  `2 * KEYWORD_WINDOW` characters plus the match, regardless of file size.
- **Allowlist regexes are fullmatch-only** against an already matched
  string, so they cannot scan arbitrarily far outside the match, and each
  one is length-capped like a rule regex.
- **Validation is a floor, not a proof.** The loader checks that every
  regex compiles and is bounded in size; it cannot prove linear-time
  behavior. Adding a rule is a reviewed change, and the provenance table
  above records where each pattern came from.

Residual risk: a future rule could still be quadratic on some adversarial
input. Mitigations are review of new rules, the per-file 5 MiB scan limit,
and the existing history-scan time budget.
