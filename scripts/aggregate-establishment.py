"""Rebuild the establishment datasets from the raw campaign files.

Run on the KVM host, where the do-tests console logs are:

    python3 scripts/aggregate-establishment.py [--results DIR] [--out DIR]

--results (default ~/pqc-audit/results) must contain the four campaigns:

  reps 1-10, one campaign per network condition (1 and 3 December 2026):
    benchmark-20261201-163549/measurements.jsonl                baseline
    benchmark-delay50-20261201-165935/measurements.jsonl        delay50
    benchmark-delay50-loss1-20261203-154413/measurements.jsonl  delay50_loss1
  reps 11-100, all conditions (run-establishment-block.py 11 100):
    benchmark-establishment-extension/measurements.jsonl

Each JSONL row names the console.log of its do-tests run. Written to --out
(default: the current directory):

  benchmark-establishment-60.csv       reps 1-10 (intermediate)
  benchmark-establishment-600.csv      reps 1-100, the published dataset
  benchmark-establishment-summary.csv  median, P95, bytes, retransmissions

From each console.log of a successful attempt, between "[IKE] initiating
IKE_SA" and "initiate completed successfully" (the initiator's log echoed
by `swanctl --initiate`):
  ike_bytes                = sum of the sizes of the [NET] "sending packet"
                             and "received packet" lines;
  ike_request_retransmits  = number of "retransmit N of request" lines.
P95 is the ceil(0.95 * n)-th of the n successful times in ascending order.

The 600-row step and the summary are the original code of 3 December 2026,
recovered from the shell history of the KVM host, with the paths made
arguments. The step that wrote benchmark-establishment-60.csv was lost; it is
rewritten here with the same criterion and checked against the original file.
The auditor columns of the delivered 600-row CSV (ke_swanctl ...
failed_assertions) are added afterwards by `results/verdicts.py harvest /`.
"""

import argparse
import csv
import json
import math
import re
from collections import Counter
from pathlib import Path
from statistics import median

EARLY_CAMPAIGNS = {
    "baseline": ("benchmark-20261201-163549", "no_added_impairment"),
    "delay50": ("benchmark-delay50-20261201-165935", "delay_50ms_to_moon"),
    "delay50_loss1": ("benchmark-delay50-loss1-20261203-154413",
                      "delay_50ms_loss_1pct_to_moon"),
}
EXTENSION = "benchmark-establishment-extension"

conditions = ("baseline", "delay50", "delay50_loss1")
profiles = ("classical", "hybrid")
packet = re.compile(r"\[NET\]\s+(sending|received) packet:.*\((\d+) bytes\)")
retry = re.compile(r"\bretransmit \d+ of request\b", re.IGNORECASE)


def handshake_counts(console):
    """(ike_bytes, ike_request_retransmits) of the initiator's handshake."""
    log = Path(console).read_text(errors="replace")
    start = log.index("[IKE] initiating IKE_SA")
    end = log.index("initiate completed successfully", start)
    handshake = log[start:end]
    packets = packet.findall(handshake)
    if {direction for direction, _ in packets} != {"sending", "received"}:
        raise ValueError("dimensioni dei pacchetti incomplete")
    return sum(int(size) for _, size in packets), len(retry.findall(handshake))


def write_csv(path, records):
    with Path(path).open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=records[0].keys())
        writer.writeheader()
        writer.writerows(records)


def build_early(results, out):
    """Reps 1-10 -> benchmark-establishment-60.csv (rewritten step)."""
    rows = []
    for condition, (folder, label) in EARLY_CAMPAIGNS.items():
        dataset = results / folder / "measurements.jsonl"
        for line in dataset.read_text().splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if item["condition"] != label or item.get("operation") != "establishment":
                raise SystemExit(f"{dataset}: riga inattesa {item}")
            row = {
                "condition": condition, "profile": item["profile"],
                "rep": item["rep"], "outcome": item["outcome"],
                "elapsed_ms": item.get("elapsed_ms"),
                "qdisc_drops": item.get("qdisc_drops"),
                "ike_bytes": None, "ike_request_retransmits": None,
                "console": item.get("console"),
            }
            if row["outcome"] == "success":
                try:
                    row["ike_bytes"], row["ike_request_retransmits"] = (
                        handshake_counts(row["console"]))
                except (OSError, ValueError, TypeError) as error:
                    print(f"Log incompleto: {condition}, {item['profile']}, "
                          f"prova {item['rep']}: {error}")
            rows.append(row)

    output = out / "benchmark-establishment-60.csv"
    write_csv(output, rows)
    print(f"CSV: {output} ({len(rows)} record)")
    return output


def build_full(results, out, early_csv):
    """Reps 1-100 -> 600-row CSV and summary (original code, paths as arguments)."""
    rows = {}

    def add(row):
        key = (row["condition"], row["profile"], int(row["rep"]))
        if key in rows:
            raise SystemExit(f"Tentativo duplicato: {key}")
        rows[key] = row

    # Le prime 60 prove hanno già byte e retry estratti dai console.log.
    with early_csv.open(newline="") as stream:
        for old in csv.DictReader(stream):
            add({
                "condition": old["condition"], "profile": old["profile"],
                "rep": int(old["rep"]), "outcome": old["outcome"],
                "elapsed_ms": float(old["elapsed_ms"]) if old["elapsed_ms"] else None,
                "ike_bytes": int(old["ike_bytes"]) if old["ike_bytes"] else None,
                "ike_request_retransmits": (
                    int(old["ike_request_retransmits"])
                    if old["ike_request_retransmits"] else None
                ),
                "console": old["console"], "note": "",
            })

    # Per le prove 11–100 leggiamo i log dell'initiator con lo stesso criterio.
    extension = results / EXTENSION / "measurements.jsonl"
    for line in extension.read_text().splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        row = {
            "condition": item["condition"], "profile": item["profile"],
            "rep": int(item["rep"]), "outcome": item["outcome"],
            "elapsed_ms": item.get("elapsed_ms"), "ike_bytes": None,
            "ike_request_retransmits": None, "console": item.get("console"),
            "note": item.get("detail", ""),
        }
        if item.get("runner_status") != 0:
            row["note"] += f" runner_status={item.get('runner_status')}"

        if row["outcome"] == "success":
            try:
                row["ike_bytes"], row["ike_request_retransmits"] = (
                    handshake_counts(row["console"]))
            except (OSError, ValueError, TypeError) as error:
                row["note"] += f" log incompleto: {error}"
        add(row)

    expected = {(c, p, n) for c in conditions for p in profiles for n in range(1, 101)}
    if rows.keys() != expected:
        missing = sorted(expected - rows.keys())
        extra = sorted(rows.keys() - expected)
        raise SystemExit(f"Copertura inattesa. Mancanti: {missing[:12]}. Extra: {extra[:12]}.")

    write_csv(out / "benchmark-establishment-600.csv", [rows[k] for k in sorted(rows)])
    print("Copertura verificata: 600 tentativi distinti, 100 per combinazione.")

    summary = []
    for condition in conditions:
        for profile in profiles:
            group = [rows[condition, profile, n] for n in range(1, 101)]
            counts = Counter(r["outcome"] for r in group)
            success = [r for r in group if r["outcome"] == "success"]
            times = sorted(r["elapsed_ms"] for r in success if r["elapsed_ms"] is not None)
            logs = [r for r in success if r["ike_bytes"] is not None]
            result = {
                "condition": condition, "profile": profile, "attempts": len(group),
                "success": counts["success"], "failed": counts["failed"],
                "timeout": counts["timeout"], "missing": counts["missing_measurement"],
                "median_ms": round(median(times), 3) if times else None,
                "p95_ms": times[math.ceil(0.95 * len(times)) - 1] if times else None,
                "complete_success_logs": len(logs),
                "median_ike_bytes": median(r["ike_bytes"] for r in logs) if logs else None,
                "ike_retries_in_success_logs": (
                    sum(r["ike_request_retransmits"] for r in logs) if logs else None
                ),
                "attempts_with_notes": sum(bool(r["note"].strip()) for r in group),
            }
            summary.append(result)
            print(json.dumps(result))

    write_csv(out / "benchmark-establishment-summary.csv", summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--results", type=Path, default=Path.home() / "pqc-audit/results",
                        help="folder with the four campaign folders")
    parser.add_argument("--out", type=Path, default=Path("."),
                        help="where to write the three CSV files")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    early_csv = build_early(args.results, args.out)
    build_full(args.results, args.out, early_csv)


if __name__ == "__main__":
    main()
