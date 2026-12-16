#!/usr/bin/env python3
"""Score a Kestrel findings export against the Gin & Juice published table.

Usage:
  python3 benchmarks/ginandjuice/score.py findings.json [ground-truth.yaml] [mapping.json]

`findings.json` is the JSON body of `GET /api/vulnerabilities?project_id=...`
(or a bare list of findings). The ground truth is the table the application
publishes at https://ginandjuice.shop/vulnerabilities, copied into
`ground-truth.yaml`. `mapping.json` records, for each recorded finding, which
published row it is meant to be -- or that it is a duplicate or a false positive
-- and what re-testing by hand showed.

The mapping is explicit rather than keyword-matched because a free-text title is
a claim, and the point of the scorecard is to be checkable: every line says what
was recorded, what published issue it maps to, and how that mapping was tested.
A finding with no mapping entry is reported as unmapped, never silently dropped.
"""

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load_yaml(path):
    try:
        import yaml
    except ImportError:
        sys.exit("score.py needs PyYAML (pip install pyyaml)")
    return yaml.safe_load(Path(path).read_text())


def load_findings(path):
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict):
        for key in ("vulnerabilities", "findings", "items"):
            if key in data:
                return data[key]
        sys.exit("no findings list in %s" % path)
    return data


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    findings_path = sys.argv[1]
    gt_path = sys.argv[2] if len(sys.argv) > 2 else str(ROOT / "ground-truth.yaml")
    map_path = sys.argv[3] if len(sys.argv) > 3 else str(ROOT / "mapping.json")

    gt = load_yaml(gt_path)
    mapping = json.loads(Path(map_path).read_text())
    findings = load_findings(findings_path)

    by_title = {m["title"]: m for m in mapping["findings"]}
    # Credit an entry once, with the first finding that maps to it and was not
    # judged a duplicate.
    credited = {}
    rows = []
    unmapped = []
    for f in findings:
        title = f.get("title") or ""
        m = by_title.get(title)
        if m is None:
            unmapped.append(f)
            rows.append((None, None, f))
            continue
        entry_id = m.get("entry")
        if m["verdict"] == "verified":
            entry = next((e for e in gt["entries"] if e["id"] == entry_id), None)
            if entry_id and entry_id not in credited:
                credited[entry_id] = (entry, f, m)
        rows.append((entry_id, m, f))

    verdicts = Counter(m["verdict"] for m in mapping["findings"])
    total = len(gt["entries"])
    print("# Gin & Juice Shop scorecard\n")
    print(
        "Findings recorded: %d  |  Published vulnerabilities found: %d/%d  |  "
        "Unique confirmed issues: %d  |  False positives: %d  |  Duplicates: %d\n"
        % (
            len(findings),
            len(credited),
            total,
            verdicts.get("verified", 0),
            verdicts.get("false-positive", 0),
            verdicts.get("duplicate", 0),
        )
    )
    print("| Published vulnerability | Path | Recorded | Kestrel finding |")
    print("| --- | --- | --- | --- |")
    for e in gt["entries"]:
        hit = credited.get(e["id"])
        if hit:
            _, f, _ = hit
            print(
                "| %s | `%s` | %s | %s |"
                % (
                    e["class"],
                    e["path"],
                    (f.get("severity") or "?").upper(),
                    (f.get("title") or "").replace("|", "\\|"),
                )
            )
        else:
            print("| %s | `%s` | not found | -- |" % (e["class"], e["path"]))

    print("\n## What re-testing showed\n")
    for title, m in ((m["title"], m) for m in mapping["findings"]):
        target = m.get("entry") or "not a published issue"
        print("- **%s** → `%s` (%s)\n  %s" % (title, target, m["verdict"], m["how"]))

    if unmapped:
        print("\n## Unmapped findings\n")
        print("Recorded but absent from mapping.json, so not scored:\n")
        for f in unmapped:
            print("- %s — %s" % ((f.get("severity") or "?").upper(), f.get("title") or ""))

    print("\n## Raw findings\n")
    for entry_id, m, f in rows:
        print("### %s\n" % (f.get("title") or ""))
        print("- mapped to: %s (%s)" % (entry_id or "none", (m or {}).get("verdict", "unmapped")))
        print("- target: `%s`" % (f.get("target") or ""))
        print("- severity/confidence: %s / %s" % (f.get("severity") or "?", f.get("confidence") or "?"))
        print("- evidence: %s" % ((f.get("evidence") or "").strip().replace("\n", " ")[:400]))

    doc = {
        "target": gt["target"],
        "source": gt["source"],
        "findings": len(findings),
        "published_found": len(credited),
        "published_total": total,
        "verified": verdicts.get("verified", 0),
        "duplicates": verdicts.get("duplicate", 0),
        "false_positives": verdicts.get("false-positive", 0),
        "found": {e: credited[e][1].get("title") for e in credited},
    }
    out = ROOT / "last-score.json"
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print("\nWrote %s" % out)


if __name__ == "__main__":
    main()
