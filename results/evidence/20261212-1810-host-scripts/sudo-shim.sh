#!/bin/sh
# Test shim for the host-side scripts: do-tests goes through the real sudo -n
# (passwordless on this bench); "-v" and tc are only logged, not executed.
echo "sudo $*" >> "$SHIM_LOG"
case "$1" in
  -v|tc) exit 0 ;;
  ./do-tests) exec /usr/bin/sudo -n "$@" ;;
  *) echo "shim: refusing sudo $*" >&2; exit 1 ;;
esac
