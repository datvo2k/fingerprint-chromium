#!/bin/sh
# Stand-in for Chromium in the integration tests: records how it was started and
# keeps requesting the test server until it is told to stop.
if [ "$1" = "--version" ]; then
	echo "Chromium 150.0.7871.186"
	exit 0
fi
for arg in "$@"; do
	case "$arg" in --user-data-dir=*) dir=${arg#--user-data-dir=} ;; esac
done
printf '%s\n' "$@" >"$dir/args"
env >"$dir/env"
id >"$dir/id"
grep -E '^Cap(Prm|Eff|Amb)' /proc/self/status >"$dir/caps"
cp /etc/nsswitch.conf /etc/resolv.conf "$dir/"
ls /sys/class/net >"$dir/links"
getent ahostsv4 echo.test >"$dir/dns"
echo keep >"$dir/cookies"
trap 'echo ok >"$dir/clean-exit"; exit 0' TERM
while :; do
	ip=$(curl -s -m 1 http://198.51.100.1/) || ip=FAIL
	echo "$ip" >>"$dir/requests"
	sleep 0.1
done
