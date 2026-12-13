"""I07 probe: what VICI lists while a CHILD rekey and an IKE rekey overlap.

carol: triggers a CHILD rekey, then an IKE rekey, polling list-sas meanwhile.
moon:  only polls (responder view).
Every distinct listing shape is printed once in full; every change is logged.
"""
import json
import subprocess
import sys
import time

import vici

ROLE = sys.argv[1]
DURATION = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0

session = vici.Session()
t0 = time.monotonic()


def ms():
    return round((time.monotonic() - t0) * 1000)


def decode(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, dict):
        return {k: decode(v) for k, v in value.items()}
    if isinstance(value, list):
        return [decode(v) for v in value]
    return value


def snapshot():
    return [decode(item) for item in session.list_sas()]


def shape(data):
    out = []
    for item in data:
        for name, ike in item.items():
            kids = [(c.get("uniqueid"), c.get("state"))
                    for c in ike.get("child-sas", {}).values()]
            out.append((name, ike.get("uniqueid"), ike.get("state"), kids))
    return out


seen = {}
last = None


def poll(seconds, tag):
    global last
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        data = snapshot()
        key = json.dumps(shape(data))
        if key != last:
            last = key
            print(f"PQCPOLL CHANGE {ROLE} t={ms()} phase={tag} shape={key}", flush=True)
            if key not in seen:
                seen[key] = len(seen)
                print(f"PQCPOLL SNAP {ROLE} n={seen[key]} t={ms()} phase={tag} "
                      + json.dumps(data), flush=True)
        time.sleep(0.02)


def home():
    for item in snapshot():
        if "home" in item:
            return item["home"]
    return None


def rekey(args, tag):
    proc = subprocess.Popen(["swanctl", "--rekey"] + args,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(f"PQCPOLL EVENT {ROLE} t={ms()} start {tag} {' '.join(args)}", flush=True)
    poll(8.0, tag)
    out = proc.communicate(timeout=30)[0]
    print(f"PQCPOLL EVENT {ROLE} rc={proc.returncode} {tag} "
          + out.strip().replace(chr(10), " | "), flush=True)


if ROLE == "carol":
    deadline = time.monotonic() + 20
    while True:
        ike = home()
        if ike and ike.get("state") == "ESTABLISHED" and int(ike.get("established", 0)) >= 3:
            break
        if time.monotonic() > deadline:
            sys.exit("PQCPOLL ERROR no stable IKE SA")
        time.sleep(0.2)
    poll(0.5, "steady")
    child_id = list(ike["child-sas"].values())[0]["uniqueid"]
    rekey(["--child-id", child_id], "child_rekey")
    ike = home()
    rekey(["--ike-id", ike["uniqueid"]], "ike_rekey")
else:
    poll(DURATION, "watch")
print(f"PQCPOLL END {ROLE} t={ms()} shapes={len(seen)}", flush=True)
