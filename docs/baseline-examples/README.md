# Baseline examples

`gossamer-suite.tokenwatch.baseline.json` is the exact baseline entry the
Gossamer suite should use for its own self-audit. It accepts the fake PEM
private key committed in `packages/gossamer-web/tests/ui_logic.test.mjs`
(blob `9308e6fb7ee0468a8c95bdf1c70ff761f2534fad`, introduced in
`c58d8e0ff6fe22075bae15d077fb0b54af1e8384`) without suppressing anything
else.

Copy it to `.tokenwatch.baseline` at the gossamer-suite repo root (or pass
`--baseline docs/.../gossamer-suite.tokenwatch.baseline.json`).
Fingerprints are bound to the immutable blob identity, so editing unrelated
lines around the fixture does not invalidate the entry, but replacing the
fixture with a different key does.

If the suite sets `TOKENWATCH_STATE_KEY`, sign the file after copying:

```
python -c "from tokenwatch.baseline import sign_file; sign_file('.tokenwatch.baseline')"
```
