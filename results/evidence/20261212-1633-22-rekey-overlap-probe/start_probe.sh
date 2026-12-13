#!/bin/sh
# Start the passive VICI poller in the background (moon).
rm -f /tmp/probe-moon.out
setsid python3 -B /etc/pqc-audit/probe_overlap.py moon 40 > /tmp/probe-moon.out 2>&1 < /dev/null &
echo "PQCPOLL started moon"
