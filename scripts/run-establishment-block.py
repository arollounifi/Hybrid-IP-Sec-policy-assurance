"""Run establishment attempts on the KVM host, with tc netem towards moon.

    python3 scripts/run-establishment-block.py FIRST LAST [--testing-dir DIR] [--out DIR]

For every attempt FIRST..LAST (1-100) it runs the six scenarios
rw-pqc-bench-{classical,hybrid}[-delay50[-loss1]] once. The netem queue on
the host interface moon-eth0 is set before each condition and reset at the
end. The order of the conditions rotates with the attempt number and the order
of the two profiles alternates. Each result is appended to
OUT/measurements.jsonl, so an interrupted block can be run again: completed
(rep, condition, profile) entries are skipped.

The published attempts 11-100 were run with `11 20` and `21 100` and the
defaults below. Since I12 each scenario also records the minimum RTT through
the tunnel after the initiation (check_rtt.py); a value that does not fit the
condition (tc netem missing or left over) stops the block, like a missing
measurement. Attempts 1-10 came from three earlier campaigns, one per
condition (see aggregate-establishment.py); the driver used for those was not
kept. Needs sudo for do-tests and tc.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
parser.add_argument("first", type=int)
parser.add_argument("last", type=int)
parser.add_argument("--testing-dir", type=Path,
                    default=Path.home() / "strongswan-6.0.4/testing",
                    help="strongSwan testing/ folder with the patch applied")
parser.add_argument("--out", type=Path,
                    default=Path.home() / "pqc-audit/results/benchmark-establishment-extension",
                    help="folder for measurements.jsonl and the runner logs")
args = parser.parse_args()

first, last = args.first, args.last
if not 1 <= first <= last <= 100:
    sys.exit("Usare numeri di prova tra 1 e 100.")

testing = args.testing_dir
out = args.out
out.mkdir(parents=True, exist_ok=True)
dataset = out / "measurements.jsonl"

conditions = [
    ("baseline", "", "no_added_impairment", []),
    ("delay50", "-delay50", "delay_50ms_to_moon", ["delay", "50ms"]),
    ("delay50_loss1", "-delay50-loss1", "delay_50ms_loss_1pct_to_moon",
     ["delay", "50ms", "loss", "1%"]),
]

def set_queue(options):
    command = ["sudo", "tc", "qdisc", "replace", "dev", "moon-eth0", "root"]
    command += ["handle", "7a10:", "netem", *options] if options else [
        "handle", "8007:", "noqueue"]
    subprocess.run(command, check=True)

done = set()
if dataset.exists():
    for line in dataset.read_text().splitlines():
        row = json.loads(line)
        done.add((row["rep"], row["condition"], row["profile"]))

subprocess.run(["sudo", "-v"], check=True)
try:
    for rep in range(first, last + 1):
        offset = (rep - 11) % len(conditions)
        order = conditions[offset:] + conditions[:offset]
        profiles = ("classical", "hybrid") if rep % 2 else ("hybrid", "classical")

        for condition, suffix, label, options in order:
            pending = [p for p in profiles if (rep, condition, p) not in done]
            if not pending:
                continue
            set_queue(options)

            for profile in pending:
                scenario = f"ikev2/rw-pqc-bench-{profile}{suffix}"
                log = out / f"{rep:03d}-{condition}-{profile}.log"
                print(f"Prova {rep} | {condition} | {profile}", flush=True)

                with log.open("w") as stream:
                    run = subprocess.run(
                        ["sudo", "./do-tests", scenario], cwd=testing,
                        stdout=stream, stderr=subprocess.STDOUT,
                    )

                row = {"rep": rep, "condition": condition, "profile": profile,
                       "runner_status": run.returncode, "runner_log": str(log)}
                try:
                    prefix = "The results are available in "
                    paths = [s[len(prefix):].strip() for s in log.read_text().splitlines()
                             if s.startswith(prefix)]
                    if len(paths) != 1:
                        raise ValueError("Percorso risultati assente o ambiguo")
                    console = Path(paths[0]) / scenario / "console.log"
                    row["console"] = str(console)
                    records = [json.loads(s.removeprefix("PQC_BENCH "))
                               for s in console.read_text(errors="replace").splitlines()
                               if s.startswith("PQC_BENCH ")]
                    if len(records) != 1:
                        raise ValueError(f"Trovate {len(records)} misure")
                    record = records[0]
                    if (record["profile"], record["condition"], record["operation"]) != (
                            profile, label, "establishment"):
                        raise ValueError("Etichetta della misura inattesa")
                    row.update(outcome=record["outcome"], elapsed_ms=record["elapsed_ms"],
                               returncode=record["returncode"])
                    if "rtt_ms" in record:  # recorded since I12
                        row.update(rtt_ms=record["rtt_ms"],
                                   rtt_consistent=record["rtt_consistent"])
                        if not record["rtt_consistent"]:
                            raise ValueError(f"RTT minimo {record['rtt_ms']} ms "
                                             f"incoerente con {label}: netem non applicato?")
                except (OSError, ValueError, KeyError) as error:
                    row.update(outcome="missing_measurement", detail=str(error))

                with dataset.open("a") as stream:
                    print(json.dumps(row), file=stream)
                print(f"  {row['outcome']} | runner={run.returncode}", flush=True)

                if row["outcome"] == "missing_measurement":
                    sys.exit(f"Misura mancante salvata. Esaminare {log} prima di proseguire.")
finally:
    set_queue([])

print(f"Blocco concluso. Dataset: {dataset}")
