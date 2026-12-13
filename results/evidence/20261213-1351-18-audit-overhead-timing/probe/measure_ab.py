"""Probe (not shipped): pqc-audit CLI run time on one stable hybrid SA.

Two tools: the delivered one (6 Dec, /etc/pqc-audit-delivered) and the current
one (/etc/pqc-audit). Two ways of timing the same command:
  polled = subprocess.run(..., stdout=DEVNULL, timeout=10), as in
           measure_overhead.py. CPython then waits in a loop of sleeps
           (1, 2, 4, ... ms, at most 50 ms), so the exit is seen only at
           about 1, 3, 7, 15, 31, 63, 113, 163 ms after the start.
  exact  = Popen + blocking wait(), with a 10 s kill timer for safety.
Second variant (MODE=cache): exact timing only, with "-B" (compile every
module at each start, as the scenarios do) vs. a warm bytecode cache
(PYTHONPYCACHEPREFIX in /tmp, warmed once), plus the bare interpreter start
("python3 -B -c pass") as the floor.
20 repetitions; the order of the four combinations rotates every repetition.
Every report must be PASS for the same IKE and CHILD SA; the current one must
carry the authentication block and the delivered one must not.
"""
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

POLICY = "/etc/pqc-audit/policies/hybrid-required.json"
TOOLS = {"current": "/etc/pqc-audit", "delivered": "/etc/pqc-audit-delivered"}
MODE = sys.argv[1] if len(sys.argv) > 1 else "polled"
if MODE == "cache":
    COMBOS = [(t, m) for t in TOOLS for m in ("exact", "cached")] + [("floor", "exact")]
else:
    COMBOS = [(t, m) for t in TOOLS for m in ("polled", "exact")]
CACHE = "/tmp/pqcab-pycache"
REPS = 20
LOG = open("/tmp/pqcab.out", "w")  # cat-ed by the second evaltest line


def say(line):
    print(line)
    LOG.write(line + "\n")
    LOG.flush()


def fail(line):
    say("PQCAB ERROR " + line)
    sys.exit(1)


def run(command, cwd, method):
    env = None
    if method == "cached":
        command = [a for a in command if a != "-B"]
        env = dict(os.environ, PYTHONPYCACHEPREFIX=f"{CACHE}-{Path(cwd).name}")
    start = time.perf_counter_ns()
    if method == "polled":
        subprocess.run(command, cwd=cwd, check=True, stdout=subprocess.DEVNULL, timeout=10)
    else:
        proc = subprocess.Popen(command, cwd=cwd, stdout=subprocess.DEVNULL, env=env)
        timer = threading.Timer(10, proc.kill)
        timer.start()
        try:
            returncode = proc.wait()
        finally:
            timer.cancel()
        if returncode:
            fail(f"exit {returncode}")
    return (time.perf_counter_ns() - start) / 1_000_000


for name, cwd in TOOLS.items():
    where = subprocess.run([sys.executable, "-B", "-c", "import pqc_audit; print(pqc_audit.__file__)"],
                           cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()
    say(f"PQCAB package {name} {where}")

for name, cwd in TOOLS.items():  # fresh cache, warmed by one untimed run
    shutil.rmtree(f"{CACHE}-{Path(cwd).name}", ignore_errors=True)
    if MODE == "cache":
        run([sys.executable, "-m", "pqc_audit.cli", "--policy", POLICY, "--json", "/tmp/pqcab-warm.json"],
            cwd, "cached")

samples = {combo: [] for combo in COMBOS}
reference = None
with tempfile.TemporaryDirectory() as tmp:
    for rep in range(REPS):
        shift = rep % len(COMBOS)
        for name, method in COMBOS[shift:] + COMBOS[:shift]:
            if name == "floor":
                samples[(name, method)].append(round(run([sys.executable, "-B", "-c", "pass"], "/", "exact"), 3))
                continue
            out = Path(tmp) / f"{name}-{method}-{rep}.json"
            command = [sys.executable, "-B", "-m", "pqc_audit.cli",
                       "--policy", POLICY, "--json", str(out)]
            elapsed = run(command, TOOLS[name], method)
            reports = json.loads(out.read_text())["reports"]
            home = [r for r in reports if r["ike_sa"]["name"] == "home"
                    and r["ike_sa"]["state"] == "ESTABLISHED"]
            if len(home) != 1 or home[0]["policy_evaluation"]["overall_verdict"] != "PASS":
                fail(f"{name} {method} rep {rep}: no single PASS home SA")
            if ("authentication" in home[0]) != (name == "current"):
                fail(f"{name} {method} rep {rep}: wrong package ran")
            ike = home[0]["ike_sa"]
            identity = (ike["unique_id"], ike["initiator_spi"], ike["responder_spi"],
                        tuple(c["unique_id"] for c in ike["children"] if c["state"] == "INSTALLED"))
            if reference is not None and identity != reference:
                fail(f"{name} {method} rep {rep}: SA changed")
            reference = identity
            samples[(name, method)].append(round(elapsed, 3))

medians = {}
for (name, method), values in samples.items():
    medians[(name, method)] = statistics.median(values)
    say("PQCAB " + json.dumps({"tool": name, "method": method, "n": len(values),
                               "median_ms": round(medians[(name, method)], 3),
                               "min_ms": min(values), "max_ms": max(values),
                               "samples_ms": values}))
for method in sorted({m for t, m in COMBOS if t != "floor"}):
    c, d = medians[("current", method)], medians[("delivered", method)]
    say(f"PQCAB {method} current-delivered={c - d:.3f} ms ratio={c / d:.3f}")
say(f"PQCAB done mode={MODE} sa={reference}")
