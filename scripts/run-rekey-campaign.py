"""Rekey campaign on the KVM host: N IKE rekeys and N CHILD rekeys.

    python3 scripts/run-rekey-campaign.py [--reps N] [--kinds ike child]
                                          [--testing-dir DIR] [--out DIR]
    python3 scripts/run-rekey-campaign.py --summarize FILE.jsonl

Each repetition runs rw-pqc-bench-ike-rekey and rw-pqc-bench-child-rekey once,
alternating their order. The timing is measured inside carol by
measure_ike_rekey.py / measure_child_rekey.py (in the scenario patch), which
print one PQC_REKEY / PQC_CHILD_REKEY JSON line; this script collects it into
OUT/measurements.jsonl. The default OUT is
~/pqc-audit/results/benchmark-rekey-<date>-<time>.

results/performance/benchmark-rekey-20.jsonl is the measurements.jsonl of the
campaign of 3 December 2026 (10 + 10). This is that campaign's code,
recovered from the shell history of the KVM host, with the paths and the
number of repetitions made arguments. --summarize prints the medians of a
dataset (also of benchmark-child-rekey-i07-10.jsonl). Needs sudo for do-tests.
"""

import argparse
import json
import statistics
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path

markers = {"ike": "PQC_REKEY ", "child": "PQC_CHILD_REKEY "}
metrics = {
    "ike": ("command_ms", "observed_ms"),
    "child": ("command_ms", "first_installed_observed_ms", "single_child_validated_ms"),
}


def summarize(rows):
    """Median of every *_ms field, per operation, over the successful rows."""
    for operation in sorted({r.get("operation") for r in rows}):
        group = [r for r in rows if r.get("operation") == operation]
        valid = [r for r in group if r.get("outcome") == "success"]
        print(f"{operation}: {dict(Counter(r.get('outcome') for r in group))}")
        keys = [k for k in valid[0] if k.endswith("_ms")] if valid else []
        for key in keys:
            values = [r[key] for r in valid if isinstance(r.get(key), (int, float))]
            print(f"  mediana {key} = {statistics.median(values):.3f} ms (n={len(values)})")


def campaign(args):
    subprocess.run(["sudo", "-v"], check=True)
    out = args.out or (Path.home() / "pqc-audit/results"
                       / datetime.now().strftime("benchmark-rekey-%Y%m%d-%H%M%S"))
    out.mkdir(parents=True)
    dataset = out / "measurements.jsonl"
    print(f"Directory della campagna: {out}", flush=True)
    rows = []

    for rep in range(1, args.reps + 1):
        order = tuple(args.kinds) if rep % 2 else tuple(reversed(args.kinds))
        for kind in order:
            scenario = f"ikev2/rw-pqc-bench-{kind}-rekey"
            log = out / f"{rep:02d}-{kind}.log"
            print(f"Prova {rep}/{args.reps}: {kind.upper()} rekey", flush=True)

            with log.open("w") as stream:
                run = subprocess.run(
                    ["sudo", "./do-tests", scenario], cwd=args.testing_dir,
                    stdout=stream, stderr=subprocess.STDOUT,
                )

            row = {"rep": rep, "kind": kind, "runner_status": run.returncode,
                   "runner_log": str(log)}
            try:
                prefix = "The results are available in "
                paths = [line[len(prefix):].strip()
                         for line in log.read_text(errors="replace").splitlines()
                         if line.startswith(prefix)]
                if len(paths) != 1:
                    raise ValueError("Directory del run non identificata")

                console = Path(paths[0]) / scenario / "console.log"
                row["console"] = str(console)
                marker = markers[kind]
                records = [line[len(marker):] for line in
                           console.read_text(errors="replace").splitlines()
                           if line.startswith(marker)]
                if len(records) != 1:
                    raise ValueError(f"Trovate {len(records)} misure")

                record = json.loads(records[0])
                if (record["operation"], record["profile"], record["condition"],
                    record["policy"]) != (f"{kind}_rekey", "hybrid", "no_added_impairment", "PASS"):
                    raise ValueError("Operazione, profilo, condizione o policy inattesi")
                for key in metrics[kind]:
                    if not isinstance(record[key], (int, float)) or record[key] < 0:
                        raise ValueError(f"Tempo non valido: {key}")
                row.update(record)
                row["outcome"] = "success" if run.returncode == 0 else "framework_failed"
            except (OSError, ValueError, KeyError) as exc:
                row.update(outcome="missing_measurement", detail=str(exc))

            with dataset.open("a") as stream:
                print(json.dumps(row), file=stream)
            rows.append(row)
            print(f"  {row['outcome']}, runner={run.returncode}", flush=True)

    print(f"\nDataset: {dataset}")
    summarize(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--reps", type=int, default=10)
    parser.add_argument("--kinds", nargs="+", choices=("ike", "child"),
                        default=["ike", "child"])
    parser.add_argument("--testing-dir", type=Path,
                        default=Path.home() / "strongswan-6.0.4/testing")
    parser.add_argument("--out", type=Path, help="new folder for the campaign")
    parser.add_argument("--summarize", type=Path, metavar="JSONL",
                        help="only print the medians of an existing dataset")
    args = parser.parse_args()

    if args.summarize:
        summarize([json.loads(line) for line in args.summarize.read_text().splitlines()
                   if line.strip()])
    else:
        campaign(args)


if __name__ == "__main__":
    main()
