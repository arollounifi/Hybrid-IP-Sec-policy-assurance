#!/bin/sh
# Prepare the strongSwan 6.0.4 KVM test bench with the pqc-tests patch and
# run one scenario. Every step is skipped when its result is already there;
# the script stops at the first error.
#
#   sh scripts/setup-testbed.sh [--prepare-only] [CHECKOUT]
#
# Run it from the package folder (the one with strongswan-6.0.4-pqc-tests.patch)
# on an Ubuntu amd64 host with /dev/kvm. CHECKOUT (default ../strongswan-repro)
# is the strongSwan checkout to create or reuse.
#
#   1. host packages (apt-get), only the missing ones
#   2. shallow clone of tag 6.0.4, commit check
#   3. scenario patch, unless already applied
#   4. sudo ./make-testing, unless the base, root and guest images all exist
#      (if only base, root image and guest kernel exist, they are reused via
#      config/testing.conf.local.reuse)
#   5. sudo ./start-testing unless the guests are running, then
#      ikev2/rw-pqc-audit-hybrid (one retry: right after start-up a guest
#      daemon may not be ready yet)
#
# --prepare-only stops after step 3. Steps 4-5 need root and take hours on a
# new host (base image, kernel and strongSwan builds).

set -eu

COMMIT=f79504994ae210904f5517abe195cccfa44843ba
PACKAGES="git python3 build-essential flex bison bc wget debootstrap e2fsprogs
parted bindfs qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients
iproute2"
GUESTS="alice bob carol dave moon sun venus winnetou"
BUILD=/srv/strongswan-testing/build
IMAGES=$BUILD/images

prepare_only=no
if [ "${1:-}" = "--prepare-only" ]; then
	prepare_only=yes
	shift
fi
PKG=$(pwd)
PATCH=$PKG/strongswan-6.0.4-pqc-tests.patch
CHECKOUT=${1:-$PKG/../strongswan-repro}
[ -f "$PATCH" ] || { echo "Run from the package folder: $PATCH not found" >&2; exit 1; }

SUDO=sudo
[ "$(id -u)" -eq 0 ] && SUDO=

step() { printf '\n== %s\n' "$*"; }

step "1. Host packages"
missing=
for package in $PACKAGES; do
	dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q "install ok installed" ||
		missing="$missing $package"
done
if [ -n "$missing" ]; then
	echo "installing:$missing"
	$SUDO apt-get update
	# shellcheck disable=SC2086
	$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y $missing
else
	echo "all installed"
fi

step "2. strongSwan 6.0.4 checkout ($CHECKOUT)"
if [ ! -e "$CHECKOUT" ]; then
	git clone --branch 6.0.4 --depth 1 https://github.com/strongswan/strongswan.git "$CHECKOUT"
else
	echo "exists"
fi
CHECKOUT=$(cd "$CHECKOUT" && pwd)
head=$(git -C "$CHECKOUT" rev-parse HEAD)
[ "$head" = "$COMMIT" ] || { echo "HEAD is $head, expected $COMMIT" >&2; exit 1; }
echo "HEAD $head"

step "3. Scenario patch"
if git -C "$CHECKOUT" apply --reverse --check "$PATCH" 2>/dev/null; then
	echo "already applied"
else
	git -C "$CHECKOUT" apply --check "$PATCH"
	git -C "$CHECKOUT" apply "$PATCH"
	echo "applied"
fi
echo "$(ls -d "$CHECKOUT"/testing/tests/ikev2/rw-pqc-* "$CHECKOUT"/testing/tests/ikev2/rw-mlkem-child-rekey | wc -l) scenarios"

if [ $prepare_only = yes ]; then
	echo
	echo "Prepared. Next: sh scripts/setup-testbed.sh $CHECKOUT"
	exit 0
fi

step "4. KVM images"
[ -c /dev/kvm ] || { echo "/dev/kvm missing: enable (nested) virtualization" >&2; exit 1; }
cd "$CHECKOUT/testing"
built=yes
for image in debian-trixie-amd64 root $GUESTS; do
	[ -f "$IMAGES/$image.qcow2" ] || built=no
done
if [ $built = yes ]; then
	echo "base, root and guest images exist: make-testing skipped"
else
	if [ -f "$IMAGES/debian-trixie-amd64.qcow2" ] && [ -f "$IMAGES/root.qcow2" ] &&
		[ -f "$BUILD/linux-6.18/arch/x86/boot/bzImage" ] && [ ! -e testing.conf.local ]; then
		cp "$PKG/config/testing.conf.local.reuse" testing.conf.local
		echo "reusing base image, root image and guest kernel (testing.conf.local)"
	fi
	$SUDO ./make-testing
fi

step "5. Guests and one scenario"
domains=$(virsh -c qemu:///system list --name 2>/dev/null ||
	$SUDO virsh -c qemu:///system list --name)
running=$(echo "$domains" | grep -c -x -E "$(echo $GUESTS | tr ' ' '|')" || true)
if [ "$running" -eq "$(echo $GUESTS | wc -w)" ]; then
	echo "guests running"
else
	$SUDO ./start-testing
	echo "waiting 60 s for the guest daemons"
	sleep 60
fi

# The verdict is read from console.log: do-tests colours its own output.
for attempt in 1 2; do
	output=$($SUDO ./do-tests ikev2/rw-pqc-audit-hybrid 2>&1) || true
	results=$(echo "$output" | sed -n 's/^The results are available in //p' | tail -1)
	console=$results/ikev2/rw-pqc-audit-hybrid/console.log
	echo "results: ${results:-none}"
	if [ -f "$console" ] && ! grep -q "~~~~~~~ FAIL ~~~~~~~" "$console" &&
		grep -q "^PQC_AUDIT_HOME_PASS$" "$console"; then
		echo
		echo "Bench ready: ikev2/rw-pqc-audit-hybrid passed ($console)."
		exit 0
	fi
	[ $attempt = 1 ] && { echo "retrying once in 30 s"; sleep 30; }
done
echo "ikev2/rw-pqc-audit-hybrid failed twice: see its console.log" >&2
exit 1
