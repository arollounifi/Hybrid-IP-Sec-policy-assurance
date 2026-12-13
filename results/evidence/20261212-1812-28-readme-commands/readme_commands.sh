#!/bin/sh
# Run the README "Usare pqc-audit" commands on carol (root, live hybrid SA).
cd /etc/pqc-audit
run() { echo "READMECHK \$ $*"; "$@" > /tmp/readmechk.out 2>&1; rc=$?; sed 's/^/READMECHK   /' /tmp/readmechk.out | grep -E "OVERALL|LIFECYCLE|POLICY PRESERVED|JSON report|invalid|cannot|^READMECHK   [0-9]" ; echo "READMECHK   exit=$rc"; }
echo "READMECHK vici $(python3 -c 'import importlib.metadata as m, vici; print(m.version("vici"), vici.__file__)')"
echo "READMECHK python $(python3 --version)"
run python3 -m pqc_audit.cli --policy policies/hybrid-required.json --json /tmp/before.json
run python3 -m pqc_audit.cli --policy policies/hybrid-required.json --json /tmp/strict.json --connection home --strict-exit
swanctl --rekey --child home > /dev/null
sleep 1
run python3 -m pqc_audit.cli --policy policies/hybrid-required.json --json /tmp/after.json
run python3 -m pqc_audit.lifecycle_cli --before /tmp/before.json --after /tmp/after.json
echo "READMECHK END"
