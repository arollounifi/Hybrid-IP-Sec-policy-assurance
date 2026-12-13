#!/bin/sh
# Copy the pqc_audit package into every scenario that ships it, check that no
# copy drifted, and regenerate strongswan-6.0.4-pqc-tests.patch.
#
#   sh scripts/update-scenario-patch.sh CHECKOUT [PACKAGE]
#
# Run it from the package folder. CHECKOUT is the strongSwan 6.0.4 git
# checkout holding the scenario folders (patch applied, then edited).
# PACKAGE (default pqc-audit/pqc_audit) is the single source of the tool. The
# test framework copies hosts/<guest>/etc into the guest, so every scenario
# needs its own copy (hosts/carol/etc/pqc-audit/pqc_audit) and the copies stay
# in the patch; they must never be edited in place.
#
# Order of the patch: the 14 scenarios of the 6 December delivery with full
# blob indexes, then the scenarios added later, in the order they were added.
# A regenerated patch therefore differs from the previous one only where files
# changed. The script only touches testing/tests/ikev2 in the checkout's index
# (intent-to-add entries, removed again at the end).

set -eu

command -v rsync > /dev/null || { echo "rsync is required (apt-get install rsync)" >&2; exit 1; }

LATE="rw-pqc-audit-ike-mismatch rw-pqc-audit-child-rekey-nopfs
rw-pqc-audit-negative-policy rw-pqc-audit-strict-exit
rw-pqc-audit-lifecycle-ike-rekey"

[ $# -ge 1 ] || { echo "usage: sh scripts/update-scenario-patch.sh CHECKOUT [PACKAGE]" >&2; exit 2; }
PKG=$(pwd)
OUT=$PKG/strongswan-6.0.4-pqc-tests.patch
[ -f "$OUT" ] || { echo "Run from the package folder: $OUT not found" >&2; exit 1; }
SOURCE=$(cd "${2:-pqc-audit/pqc_audit}" && pwd)
cd "$1"
SCENARIOS=testing/tests/ikev2

# 1. One source for the package.
find "$SOURCE" -name __pycache__ -prune -exec rm -rf {} +
copies=0
for copy in $SCENARIOS/*/hosts/carol/etc/pqc-audit/pqc_audit; do
	[ -d "$copy" ] || continue
	rsync -a --delete --exclude __pycache__ "$SOURCE/" "$copy/"
	copies=$((copies + 1))
done
for copy in $SCENARIOS/*/hosts/carol/etc/pqc-audit/pqc_audit; do
	[ -d "$copy" ] || continue
	diff -r -x __pycache__ "$SOURCE" "$copy" > /dev/null || { echo "DRIFT: $copy" >&2; exit 1; }
done
stray=$(find $SCENARIOS -name __pycache__ | wc -l)
[ "$stray" -eq 0 ] || { echo "remove the __pycache__ folders under $SCENARIOS first" >&2; exit 1; }
echo "package copies in sync: $copies"

# 2. Regenerate the patch.
early=$(cd $SCENARIOS && ls -d rw-pqc-* rw-mlkem-child-rekey |
	grep -v -x -F "$(echo $LATE | tr ' ' '\n')" | sed "s|^|$SCENARIOS/|")
git add -N $SCENARIOS
{
	# shellcheck disable=SC2086
	git diff --full-index -- $early
	for scenario in $LATE; do
		[ -d $SCENARIOS/$scenario ] && git diff -- $SCENARIOS/$scenario
	done
} > "$OUT.new"
git reset -q -- $SCENARIOS
mv "$OUT.new" "$OUT"
echo "$(ls -d $SCENARIOS/rw-pqc-* $SCENARIOS/rw-mlkem-child-rekey | wc -l) scenarios," \
	"$(grep -c '^diff --git ' "$OUT") files -> $OUT"
