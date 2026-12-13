"""Probe (not shipped): where the pqc-audit CLI spends its time on carol.

For each tool (current /etc/pqc-audit, delivered /etc/pqc-audit-delivered),
with a warm bytecode cache: -X importtime of one CLI run (cumulative us of the
top-level imports), then the VICI calls timed in-process (median of 20).
"""
import json
import os
import re
import statistics
import subprocess
import sys

POLICY = "/etc/pqc-audit/policies/hybrid-required.json"
TOOLS = {"current": "/etc/pqc-audit", "delivered": "/etc/pqc-audit-delivered"}
LOG = open("/tmp/pqcprof.out", "w")


def say(line):
    print(line)
    LOG.write(line + "\n")
    LOG.flush()


VICI_TIMER = r"""
import json, statistics, sys, time
import vici
s = vici.Session()
calls = {"list_sas": lambda: list(s.list_sas()),
         "list_conns": lambda: list(s.list_conns()),
         "list_certs": lambda: list(s.list_certs({"type": "X509", "flag": "NONE"})),
         "list_certs_all": lambda: list(s.list_certs())}
out = {}
for name, call in calls.items():
    t = []
    for _ in range(20):
        a = time.perf_counter_ns(); call(); t.append((time.perf_counter_ns() - a) / 1e6)
    out[name] = round(statistics.median(t), 3)
a = time.perf_counter_ns(); vici.Session(); out["session_open"] = round((time.perf_counter_ns() - a) / 1e6, 3)
print(json.dumps(out))
"""

for name, cwd in TOOLS.items():
    env = dict(os.environ, PYTHONPYCACHEPREFIX=f"/tmp/pqcprof-pycache-{name}")
    command = [sys.executable, "-X", "importtime", "-m", "pqc_audit.cli",
               "--policy", POLICY, "--json", f"/tmp/pqcprof-{name}.json"]
    subprocess.run(command, cwd=cwd, env=env, capture_output=True, check=True)  # warm the cache
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, check=True)
    rows = []
    for line in result.stderr.splitlines():
        m = re.match(r"import time:\s+(\d+) \|\s+(\d+) \|( *)(\S+)", line)
        if m and len(m.group(3)) <= 1:          # top-level imports only
            rows.append((int(m.group(2)), m.group(4)))
    total = sum(c for c, _ in rows)
    top = sorted(rows, reverse=True)[:12]
    say(f"PQCPROF imports {name} total_ms={total / 1000:.1f} " +
        " ".join(f"{mod}={c / 1000:.1f}" for c, mod in top))
    vici_times = subprocess.run([sys.executable, "-c", VICI_TIMER], cwd=cwd, env=env,
                                capture_output=True, text=True, check=True).stdout.strip()
    say(f"PQCPROF vici {name} {vici_times}")
say("PQCPROF done")
