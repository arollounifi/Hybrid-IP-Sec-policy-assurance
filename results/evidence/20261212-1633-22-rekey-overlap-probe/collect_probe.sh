#!/bin/sh
# Wait for the poller to finish, then print its output (moon).
i=0
while [ $i -lt 60 ]; do
    grep -q "PQCPOLL END" /tmp/probe-moon.out 2>/dev/null && break
    sleep 1; i=$((i+1))
done
cat /tmp/probe-moon.out
