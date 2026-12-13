#!/bin/sh
# Probe for I12: would the delivered check (an immediate list-sas right after
# "swanctl --rekey --child home") have matched, and does the waiting one match?
P="child-sas.*home.*state=INSTALLED.*encr-alg=AES_GCM_16 encr-keysize=256 dh-group=CURVE_25519 ake1=ML_KEM_768"
listing=$(swanctl --list-sas --raw 2> /dev/null)
echo "$listing" | grep -q "$P" && immediate=match || immediate=nomatch
old=$(echo "$listing" | grep -o "home-1 {name=home uniqueid=1 reqid=1 state=[A-Z]*" | sed "s/.*state=//")
start=$(date +%s%N)
sh /etc/pqc-audit/wait-rekeyed-child.sh | grep -q "$P" && waited=match || waited=nomatch
echo "RACEPROBE immediate=$immediate old_child=${old:-gone} waited=$waited wait_ms=$(( ($(date +%s%N) - start) / 1000000 ))"
