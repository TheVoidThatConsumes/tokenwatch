"""
benchmark.py — precision/recall harness for tokenwatch against a labeled corpus

Corpus format (JSONL, one record per line):

    {"text": "...", "label": "secret" | "benign", "category": "optional"}

- `text`     the text to scan (one file, one snippet, one fixture).
- `label`    ground truth. "secret" means text contains a real credential;
             "benign" means it contains none. A JSON boolean is accepted too
             (`true` = secret, `false` = benign) because SecretBench's ground
             truth column is a boolean; `1`/`0` and "true"/"false" strings
             work as well.
- `category` optional free-form metadata (SecretBench-style secret type).
             A non-string value is ignored. Extra fields are ignored, so
             SecretBench metadata rows can be mapped to this format by
             copying the file content into `text` and the boolean label into
             `label`.

Blank lines are ignored. Malformed lines (bad JSON, missing text, unknown
label) are skipped with a warning; they are counted in the report, never
scanned. Warnings name the line and the reason only: a malformed record may
still contain a secret, so its text and field values are never echoed.
`--limit N` stops reading after N valid samples, so `skipped` only counts the
lines before that cutoff.

Exit code: 0 when the corpus produced at least one usable sample, 2 when it
cannot be read or has none (empty or fully malformed).

Measurement, per detector d and per sample:
    d fires (any finding from d) and the sample is secret -> TP
    d fires and the sample is benign                       -> FP
    d does not fire and the sample is secret                -> FN
    d does not fire and the sample is benign                -> TN

A detector is credited when it fires on a secret sample, even if another
detector produced the finding a human would have pointed at: the corpus is
labeled per sample, not per span. Per-detector recall therefore counts every
labeled secret the detector missed, not only the ones it was expected to
catch -- it answers "how often did this detector fire on a secret", which is
not a fair accuracy score for a narrow provider rule. Overall (any detector
fires) is the scanner-level number. Detectors that never fire are omitted.

Usage:
    python -m tokenwatch.benchmark CORPUS.jsonl [--limit N] [--json]
"""

import argparse
import json
import sys
from collections import namedtuple
from decimal import Decimal, ROUND_HALF_UP

try:
    from tokenwatch.scanner_core import detector_for_finding, scan_text
except ImportError:  # script-dir layout (python tokenwatch/benchmark.py)
    from scanner_core import detector_for_finding, scan_text

SECRET = "secret"
BENIGN = "benign"

Sample = namedtuple("Sample", "line text label category")

_TRUE_LABELS = {"secret", "true"}
_FALSE_LABELS = {"benign", "false", "non-secret"}


# ---------------------------------------------------------------------------
# Corpus loading
# ---------------------------------------------------------------------------

def _normalize_label(value):
    """'secret'/'benign' from the documented spellings, or None."""
    if isinstance(value, bool):
        return SECRET if value else BENIGN
    if isinstance(value, int) and value in (0, 1):
        return SECRET if value else BENIGN
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUE_LABELS:
            return SECRET
        if lowered in _FALSE_LABELS:
            return BENIGN
    return None


def load_corpus(path, limit=None):
    """Read a JSONL corpus.

    Returns (samples, skipped, warnings). Warnings never echo the record's
    content: a malformed line may still contain a secret, so only the line
    number and the reason are reported. With `limit`, reading stops after
    that many valid samples (a bounded subset of a large corpus).
    """
    samples = []
    skipped = 0
    warnings = []
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            if limit is not None and len(samples) >= limit:
                break
            line = raw.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                skipped += 1
                warnings.append(f"line {lineno}: skipped malformed JSON ({exc.msg})")
                continue
            if not isinstance(record, dict):
                skipped += 1
                warnings.append(f"line {lineno}: skipped non-object record")
                continue
            text = record.get("text")
            label = _normalize_label(record.get("label"))
            category = record.get("category", "")
            if not isinstance(text, str):
                skipped += 1
                warnings.append(f"line {lineno}: skipped record without a string 'text'")
                continue
            if label is None:
                skipped += 1
                # Never echo the value: it may be secret-shaped.
                warnings.append(f"line {lineno}: skipped record with unrecognized label")
                continue
            if not isinstance(category, str):
                category = ""  # metadata only; never a reason to drop a sample
            samples.append(Sample(lineno, text, label, category))
    return samples, skipped, warnings


# ---------------------------------------------------------------------------
# Classification and metrics
# ---------------------------------------------------------------------------

def scan_detectors(text):
    """Detector keys that fired for one text, sorted (the default classifier)."""
    return tuple(sorted({detector_for_finding(f) for f in scan_text(text)}))


def _ratio(numerator, denominator):
    """Rounded ratio (half up), or None when the denominator is zero."""
    if not denominator:
        return None
    value = Decimal(numerator) / Decimal(denominator)
    return float(value.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


def _metrics(tp, fp, fn, tn):
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
    }


def compute_report(samples, classify=scan_detectors, corpus=None, skipped=0):
    """Confusion counts and precision/recall/F1 per detector and overall.

    `classify(text)` returns an iterable of detector names; it is injectable
    so the metric arithmetic can be tested without the scanner. Because a
    detector either fires or not on each sample, FN/TN follow from the label
    totals: fn = secrets - tp, tn = benign - fp.
    """
    secret_total = sum(1 for s in samples if s.label == SECRET)
    benign_total = len(samples) - secret_total
    overall_tp = overall_fp = 0
    hits = {}  # detector -> [tp, fp]
    false_positives = []  # flagged benign samples, for triage (never text)
    false_negatives = []  # missed secret samples, for triage (never text)
    for sample in samples:
        actual = sample.label == SECRET
        predicted = set(classify(sample.text))
        if predicted:
            if actual:
                overall_tp += 1
            else:
                overall_fp += 1
                false_positives.append({
                    "line": sample.line,
                    "category": sample.category,
                    "detectors": sorted(predicted),
                })
        elif actual:
            false_negatives.append({
                "line": sample.line,
                "category": sample.category,
            })
        for detector in predicted:
            entry = hits.setdefault(detector, [0, 0])
            entry[0 if actual else 1] += 1
    return {
        "corpus": str(corpus) if corpus is not None else None,
        "samples": {
            "total": len(samples),
            "secret": secret_total,
            "benign": benign_total,
            "skipped": skipped,
        },
        "overall": _metrics(
            overall_tp, overall_fp,
            secret_total - overall_tp, benign_total - overall_fp,
        ),
        "by_label": {
            SECRET: {
                "total": secret_total,
                "detected": overall_tp,
                "missed": secret_total - overall_tp,
            },
            BENIGN: {
                "total": benign_total,
                "flagged": overall_fp,
                "clean": benign_total - overall_fp,
            },
        },
        "per_detector": {
            detector: _metrics(tp, fp, secret_total - tp, benign_total - fp)
            for detector, (tp, fp) in sorted(hits.items())
        },
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _fmt(value):
    return "-" if value is None else f"{value:.4f}"


def format_report(report):
    """Human-readable table for one report."""
    samples = report["samples"]
    overall = report["overall"]
    width = max([50, len("overall")] + [len(d) for d in report["per_detector"]])
    lines = [
        "tokenwatch benchmark",
        f"  corpus : {report['corpus'] or '-'}",
        f"  samples: {samples['total']} valid "
        f"(secret {samples['secret']}, benign {samples['benign']}), "
        f"{samples['skipped']} skipped",
        "",
        f"  {'detector':{width}} {'TP':>4} {'FP':>4} {'FN':>4} "
        f"{'precision':>9} {'recall':>7} {'F1':>7}",
        f"  {'overall':{width}} {overall['tp']:>4} {overall['fp']:>4} "
        f"{overall['fn']:>4} {_fmt(overall['precision']):>9} "
        f"{_fmt(overall['recall']):>7} {_fmt(overall['f1']):>7}",
    ]
    for detector, entry in report["per_detector"].items():
        lines.append(
            f"  {detector:{width}} {entry['tp']:>4} {entry['fp']:>4} "
            f"{entry['fn']:>4} {_fmt(entry['precision']):>9} "
            f"{_fmt(entry['recall']):>7} {_fmt(entry['f1']):>7}"
        )
    secret = report["by_label"][SECRET]
    benign = report["by_label"][BENIGN]
    lines.extend([
        "",
        "  confusion by label:",
        f"    secret  {secret['detected']}/{secret['total']} detected, "
        f"{secret['missed']} missed",
        f"    benign  {benign['flagged']}/{benign['total']} flagged, "
        f"{benign['clean']} clean",
    ])
    return "\n".join(lines)


def run(corpus, limit=None, json_output=False, out=None, err=None):
    """Load, measure and print one corpus. Returns the process exit code."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    try:
        samples, skipped, warnings = load_corpus(corpus, limit=limit)
    except OSError as exc:
        print(f"tokenwatch benchmark: error: cannot read corpus: {exc}", file=err)
        return 2
    for warning in warnings:
        print(f"tokenwatch benchmark: warning: {warning}", file=err)
    report = compute_report(samples, corpus=corpus, skipped=skipped)
    if json_output:
        print(json.dumps(report, indent=2), file=out)
    else:
        print(format_report(report), file=out)
    if not samples:
        # Nothing was measured: a CI step must not pass on a broken corpus.
        print("tokenwatch benchmark: error: corpus has no usable samples", file=err)
        return 2
    return 0


def _positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tokenwatch benchmark",
        description="Measure tokenwatch precision/recall/F1 on a labeled JSONL corpus.",
    )
    parser.add_argument(
        "corpus",
        help="labeled JSONL corpus: one {\"text\", \"label\", \"category\"} per line",
    )
    parser.add_argument(
        "--limit", type=_positive_int, default=None,
        help="evaluate at most N valid samples (bounded subset of a large "
             "corpus; lines after the cutoff are not read, so 'skipped' is "
             "partial)",
    )
    parser.add_argument(
        "--json", action="store_true", dest="json_output",
        help="emit the report as JSON instead of a table",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    return run(args.corpus, limit=args.limit, json_output=args.json_output)


if __name__ == "__main__":
    sys.exit(main())
