#!/usr/bin/env python3
"""Assemble the synthetic labeled corpus used by the benchmark tests.

`mini_corpus.json` stores credential material as fragments (`parts`), so
neither the manifest nor this file contains a secret-shaped literal and
tokenwatch's own self-scan stays clean. Nothing here is a real credential:
the cases are fake keys, documented examples and ordinary text.

Usage:
    python3 tests/fixtures/secretbench/assemble.py /tmp/secretbench-mini.jsonl
    python3 -m tokenwatch.benchmark /tmp/secretbench-mini.jsonl
"""

import argparse
import base64
import json
from pathlib import Path

MANIFEST = Path(__file__).with_name("mini_corpus.json")


def build_corpus(manifest=MANIFEST):
    """Return the fixture records with each case's fragments joined."""
    data = json.loads(Path(manifest).read_text(encoding="utf-8"))
    records = []
    for case in data["cases"]:
        text = case.get("prefix", "") + "".join(case["parts"])
        if case.get("encode") == "base64":
            text = base64.b64encode(text.encode()).decode()
        records.append({
            "text": text,
            "label": case["label"],
            "category": case["category"],
            "id": case["name"],
        })
    return records


def write_corpus(path, manifest=MANIFEST):
    """Write the assembled corpus as JSONL; returns the sample count."""
    records = build_corpus(manifest)
    with open(path, "w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")
    return len(records)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", help="where to write the assembled JSONL corpus")
    args = parser.parse_args(argv)
    count = write_corpus(args.output)
    print(f"wrote {count} synthetic samples to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
