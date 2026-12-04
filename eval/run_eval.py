"""Detection quality report: runs backend/analyzer.py over eval/dataset.jsonl.

Per row, the detected `type` values are counted and compared with the `expected` list. A type listed twice
means two secrets of that type, so a missed second secret counts as a false negative.
  python eval/run_eval.py [--out eval/RESULTS.md] [--min-recall 0.9 --min-precision 0.9]
Exit code 1 if the overall (micro) recall or precision is below the given threshold.
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from analyzer import analyze_prompt  # noqa: E402


def ratio(num, den):
    return num / den if den else 1.0


def counts():
    return {"tp": 0, "fp": 0, "fn": 0}


def table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    return out + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=str(HERE / "dataset.jsonl"))
    ap.add_argument("--out")
    ap.add_argument("--min-recall", type=float)
    ap.add_argument("--min-precision", type=float)
    args = ap.parse_args()

    by_type = defaultdict(counts)
    by_tag = defaultdict(lambda: {**counts(), "rows": 0, "fp_rows": 0})
    misses, extras = [], []
    n = 0
    for line in Path(args.dataset).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        n += 1
        got = Counter(v["type"] for v in analyze_prompt(row["text"])["violations"])
        want = Counter(row["expected"])
        tag = by_tag[row["tag"]]
        tag["rows"] += 1
        tag["fp_rows"] += bool(got - want)
        for t in got | want:
            tp = min(got[t], want[t])
            for key, k in (("tp", tp), ("fp", got[t] - tp), ("fn", want[t] - tp)):
                by_type[t][key] += k
                tag[key] += k
            misses += [f"{row['id']}({t})"] * (want[t] - tp)
            extras += [f"{row['id']}({t})"] * (got[t] - tp)

    total = counts()
    for c in by_type.values():
        for k in total:
            total[k] += c[k]

    def prf(c):
        p, r = ratio(c["tp"], c["tp"] + c["fp"]), ratio(c["tp"], c["tp"] + c["fn"])
        return p, r, ratio(2 * p * r, p + r) if p + r else 0.0

    md = [f"# Detection eval ({n} rows)", "", "## Per category", ""]
    rows = []
    for t in sorted(by_type):
        c = by_type[t]
        p, r, f = prf(c)
        rows.append((t, c["tp"], c["fp"], c["fn"], f"{p:.3f}", f"{r:.3f}", f"{f:.3f}"))
    p, r, f = prf(total)
    rows.append(("**OVERALL (micro)**", total["tp"], total["fp"], total["fn"], f"{p:.3f}", f"{r:.3f}", f"{f:.3f}"))
    md += table(["type", "TP", "FP", "FN", "precision", "recall", "F1"], rows)

    md += ["", "## Per tag", ""]
    rows = []
    for t in sorted(by_tag):
        c = by_tag[t]
        rows.append((t, c["rows"], c["tp"], c["fn"], c["fp"], f"{ratio(c['tp'], c['tp'] + c['fn']):.3f}",
                     f"{ratio(c['fp_rows'], c['rows']):.3f}"))
    md += table(["tag", "rows", "TP", "FN", "FP", "recall", "false-positive row rate"], rows)
    md += ["", "## Missed (FN)", "", ", ".join(misses) or "none", "", "## Wrong matches (FP)", "",
           ", ".join(extras) or "none", ""]
    report = "\n".join(md)
    print(report)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8", newline="\n")

    failed = False
    if args.min_recall is not None and r < args.min_recall:
        print(f"FAIL: recall {r:.3f} < {args.min_recall}", file=sys.stderr)
        failed = True
    if args.min_precision is not None and p < args.min_precision:
        print(f"FAIL: precision {p:.3f} < {args.min_precision}", file=sys.stderr)
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
