import json
import subprocess
import sys
from pathlib import Path

first, last = map(int, sys.argv[1:3])
if not 11 <= first <= last <= 100:
    sys.exit("Usare numeri di prova tra 11 e 100.")

testing = Path.home() / "strongswan-6.0.4/testing"
out = Path.home() / "pqc-audit/results/benchmark-establishment-extension"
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
