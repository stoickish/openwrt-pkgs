#!/bin/sh
# Run from the package root with the native binary already built.
set -eu
. ./files/ethertype-sink.init
PROG=./src/ethertype-sink
config_get_bool() { enabled=1; }
config_get() {
	case "$3" in
		interface) interface=br-lan.3 ;;
		ethertype) ethertype="$test_type" ;;
	esac
}
procd_open_instance() { echo "start $1"; }
procd_set_param() { echo "$*"; }
procd_close_instance() { :; }
logger() { echo "log $*"; }
config_load() { :; }
config_foreach() {
	test_type=0x88A8; "$1" first
	test_type=0x88a8; "$1" duplicate
	test_type=bogus; "$1" bad
	test_type=0x8899; "$1" realtek
}
result=$(start_service 2>&1)
test "$(echo "$result" | grep -c '^start ')" = 2
echo "$result" | grep -Fx 'start first'
echo "$result" | grep -Fx 'start realtek'
echo "$result" | grep -F 'duplicate'
echo "$result" | grep -F 'bad'
test "$(echo "$result" | grep -c 'daemon.warn')" = 1
echo "$result" | grep -F 'command ./src/ethertype-sink br-lan.3 0x88a8'
