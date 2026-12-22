#!/bin/sh
# Run on OpenWrt from a temporary directory with the unpacked APK contents.
# Uses a unique service and UCI directory, never the installed service.
set -eu
device=${1:?Specify a Linux network device}
case "$device" in *[!a-zA-Z0-9_.-]*) exit 2 ;; esac
test -d "/sys/class/net/$device"
test -x ./usr/sbin/ethertype-sink
work=$(mktemp -d /tmp/sinktest.XXXXXX)
service=sinktest${work##*.}
script="$work/$service"
query="{\"name\":\"$service\"}"

cleanup() {
	trap - EXIT
	ubus call service delete "$query" >/dev/null 2>&1 || :
	rm -f "$script" "$work/config/$service" "/var/lock/procd_$service.lock"
	rmdir "$work/config" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/config"
cp ./etc/init.d/ethertype-sink "$script"
cat >> "$script" <<'EOF'
SERVICE=${initscript##*/}
UCI_CONFIG_DIR=${initscript%/*}/config
PROG=$PWD/usr/sbin/ethertype-sink
EOF
chmod 700 "$script"

configure() {
	printf 'config listener realtek\n option interface %s\n option ethertype 0x8899\n option enabled %s\n' \
		"$device" "$1" > "$work/config/$service"
}

pid() {
	ubus call service list "$query" | jsonfilter -e "@['$service'].instances.realtek.pid"
}

wait_ready() {
	local count=0 current
	while [ "$count" -lt 15 ]; do
		current=$(pid) || current=
		if [ -n "$current" ] && [ "$current" != "$1" ] &&
		   [ "$(readlink "/proc/$current/exe")" = "$PWD/usr/sbin/ethertype-sink" ] &&
		   "$script" status | grep -q 'socket=registered .*seccomp=filter'; then
			echo "$current"
			return 0
		fi
		count=$((count + 1))
		sleep 1
	done
	echo "Timed out waiting for $service" >&2
	return 1
}

configure 1
"$script" start
first=$(wait_ready "")
"$script" status
kill -TERM "$first"
second=$(wait_ready "$first")
"$script" status
configure 0
"$script" reload
for delay in 1 2 3 4 5; do
	[ ! -d "/proc/$second" ] && break
	sleep 1
done
test ! -d "/proc/$second"
test -z "$(pid)"
echo "PASS: status, respawn and reload"
