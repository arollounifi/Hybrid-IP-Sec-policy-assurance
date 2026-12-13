"""Archive the audit-overhead samples of one do-tests run.

    sudo ./do-tests ikev2/rw-pqc-bench-audit-overhead        # in testing/
    python3 scripts/archive-audit-overhead.py RUN [--testresults DIR] [--out DIR]

measure_overhead.py (in the scenario patch) runs the CLI 10 times on carol
against the same stable hybrid SA, checks that every report is PASS for the
same IKE and CHILD SA, and prints one PQC_OVERHEAD JSON line with the 10
times. This script takes that line from
TESTRESULTS/RUN/ikev2/rw-pqc-bench-audit-overhead/console.log, checks it
(10 samples, median as printed) and writes OUT/audit-overhead.json plus a copy
of the console log as OUT/audit-overhead-RUN.log.

The published files come from run 20261203-1611-15. This is the code used on
3 December 2026, recovered from the shell history of the KVM host, with the
run and the paths made arguments.
"""

import argparse
import json
import shutil
from pathlib import Path
from statistics import median

parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
parser.add_argument("run", help="do-tests run, e.g. 20261203-1611-15")
parser.add_argument("--testresults", type=Path,
                    default=Path("/srv/strongswan-testing/testresults"))
parser.add_argument("--out", type=Path, default=Path("results/performance"))
args = parser.parse_args()

run = args.run
scenario = "ikev2/rw-pqc-bench-audit-overhead"
log = args.testresults / run / scenario / "console.log"
out = args.out
out.mkdir(parents=True, exist_ok=True)

prefix = "PQC_OVERHEAD "
records = [
    json.loads(line.removeprefix(prefix))
    for line in log.read_text(encoding="utf-8").splitlines()
    if line.startswith(prefix)
]
if len(records) != 1:
    raise SystemExit(f"Atteso un record PQC_OVERHEAD, trovati {len(records)}")

record = records[0]
samples = record["samples_ms"]
measured = round(median(samples), 3)
if len(samples) != 10 or measured != record["median_ms"]:
    raise SystemExit(f"Verifica campioni: n={len(samples)}, mediana={measured}")

shutil.copyfile(log, out / f"audit-overhead-{run}.log")
(out / "audit-overhead.json").write_text(
    json.dumps(record, indent=2) + "\n", encoding="utf-8"
)
print(f"Overhead archiviato: {len(samples)} campioni | mediana {measured:.3f} ms | policy {record['policy']}")
