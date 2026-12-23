# AGENTS.md

This file provides guidance to AI agents when working with code in this repository.

## Repository Purpose

Custom OpenWrt package feed hosted at `https://github.com/stoickish/openwrt-pkgs.git`. To use it, add to OpenWrt's `feeds.conf`:

```
src-git stoickish https://github.com/stoickish/openwrt-pkgs.git
```

Then run `./scripts/feeds update stoickish && ./scripts/feeds install -a -p stoickish` from an OpenWrt build tree.

## Building Packages

Packages are built inside an OpenWrt build tree — there is no standalone build. From the OpenWrt root:

```bash
# Build a specific package
make package/jitterentropy-rustrngd/compile V=s
make package/filogic-optimizer/compile V=s
make package/ethertype-sink/compile V=s

# Download sources first (required for jitterentropy-rustrngd)
make package/jitterentropy-rustrngd/download
```

`V=s` shows full compiler output, useful for diagnosing cross-compile issues.

## Package Structure

Each package lives under `utils/<name>/` and follows standard OpenWrt conventions:

- `Makefile` — OpenWrt package definition (metadata, build steps, install rules)
- `files/` — runtime files installed verbatim (init scripts, shell scripts)
- `src/` — source code copied into `PKG_BUILD_DIR` during `Build/Prepare`

## Versioning — MANDATORY

**Every code change to any package MUST bump `PKG_RELEASE`.** This ensures OpenWrt's build system detects the change and rebuilds/reinstalls the package. No exceptions.

### PKG_RELEASE bump rules

- Bump `PKG_RELEASE` by 1 for every change, no matter how small.
- When `PKG_VERSION` is changed, reset `PKG_RELEASE` to 1.
- `PKG_VERSION` changes for significant releases only (feature addition, breaking change).

### Cargo.toml / PKG_VERSION consistency (Rust packages only)

For packages with a `Cargo.toml` (currently `jitterentropy-rustrngd`):
- `Cargo.toml` `version` field MUST match `PKG_VERSION` in the Makefile.
- When bumping `PKG_VERSION`, update `Cargo.toml` to the same value.
- When bumping only `PKG_RELEASE` (patch-level change), `Cargo.toml` version stays unchanged.

### Non-Rust packages

Packages without `Cargo.toml` (`filogic-optimizer` and `ethertype-sink`) only need `PKG_RELEASE` bumps — no other version file to sync.

## jitterentropy-rustrngd

Rust daemon replacing `urngd`. This package targets OpenWrt trees with the integrated Rust toolchain.

Include `$(INCLUDE_DIR)/rust-package.mk` after `package.mk` and use `$(RUST_PKG_DEPENDS)` in the package's `DEPENDS`. The helper provides the build dependencies. The packages feed removed its `rust/host` package and Rust helpers.

**Build flow:**
1. OpenWrt downloads crates using the versions and checksums from `src/Cargo.lock`. Keep the lockfile in sync with Cargo.toml and verify a clean offline build after dependency changes. `Build/Prepare` vendors the crates, copies `src/` to `PKG_BUILD_DIR` and unpacks `jitterentropy-library-<ver>.tar.gz` from `DL_DIR` into `PKG_BUILD_DIR/jitterentropy-library/`
2. `build.rs` clears `TARGET_CFLAGS` and `CFLAGS` (to exclude all OpenWrt compiler flags), parses CFLAGS from `jitterentropy-library/Makefile`, then compiles the C sources into a static lib via the `cc` crate
3. Cargo links the static lib and produces the binary, installing it to `PKG_INSTALL_DIR`
4. `scripts/patch-integrity.py` runs post-build. The patcher and runtime checker validate ELF headers and load segment bounds, then require a unique, complete `JENTRNG_INTG_V2` record in a readable file-backed `PT_LOAD` segment. Both hash executable `PT_LOAD` segments, excluding the ELF header, program headers, and integrity record. The patcher writes the 64-byte HMAC-SHA3-512 digest into its slot. The verifier compares the on-disk and loaded records, then verifies the digest. The daemon reuses jitterentropy's SHA-3 functions with a 72-byte rate for SHA3-512.

**Critical constraints:**
- All OpenWrt `TARGET_CFLAGS`/`CFLAGS` are discarded — cc-rs appends environment flags *after* programmatic flags, which would override mandatory settings like `-O0`. There is no OpenWrt built-in way to opt a single package out, so the env vars are cleared in `build.rs`.
- CFLAGS are parsed from the upstream `jitterentropy-library/Makefile` at build time rather than hard-coded. The Makefile is a `cargo:rerun-if-changed` dependency so flag changes in future library releases trigger automatic rebuilds.
- `-O0` is mandatory — any optimization eliminates the CPU timing jitter that is the entropy source. Do not change this.
- `-fstack-protector-strong` is hard-coded separately because it lives inside a Makefile conditional block (`ENABLE_STACK_PROTECTOR=1` && GCC >= 4.9) that the simple Makefile parser cannot evaluate.

**jitterentropy-library version:** Declared as `JENT_LIB_VERSION` in the Makefile. After changing the version, update `JENT_LIB_HASH` with the actual SHA-256 of the downloaded tarball.

**FFI surface** (`src/src/jent_ffi.rs`): declares `jent_entropy_init_ex`, `jent_entropy_collector_alloc`, `jent_entropy_collector_free`, `jent_read_entropy` (entropy), plus `jent_sha3_tester`, `jent_sha3_256_init`, `jent_sha3_update`, and `jent_sha3_final` (SHA-3). `Sha3Ctx::sha3_512` sets the SHA3-512 parameters after the C initializer resets the state.

**Collector modes:** Both `jent_entropy_init_ex` and `jent_entropy_collector_alloc` use `JENT_MIN_OSR` and the same flags: `JENT_FORCE_FIPS`, `JENT_NTG1`, and `JENT_DISABLE_INTERNAL_TIMER`. NTG.1 requires a suitable hardware timer. The explicit timer flag also prevents the startup self-test from trying the internal timer. The daemon reads through `jent_read_entropy` for SP800-90B operation.

**Linux privilege drop:** Use the target's `libc::SYS_capset` and `libc::PR_SET_NO_NEW_PRIVS` constants. The ignored `drop_caps_sets_linux_thread_security_state` test requires `CAP_SYS_ADMIN` and checks the effective, permitted, and inheritable capability sets and `NoNewPrivs` through procfs.

**Entropy injection failures:** A jitterentropy read error exits with status 1 immediately. The daemon gives `RNDADDENTROPY` up to 10 attempts with one second between attempts, reusing the same sample. Exhausting those attempts also exits with status 1. The collector writes directly into the zeroizing ioctl buffer, which is wiped on every return from the injection helper, including partial read failures. These rules apply to the initial seed and periodic reseeds, and procd handles restarts.

**Resource cleanup:** The daemon loop owns the jitterentropy collector through `EntropyCollector` and the `/dev/random` descriptor through `OwnedFd`. Errors return from the loop, dropping both resources before `main` logs the error and exits.

**Reseed interval:** The daemon injects entropy every 128 seconds. The interval uses an assumed kernel RNG output rate of 1024 bits/s and a reference output volume of 2^17 bits. Linux manages its own RNG reseeds separately.

## filogic-optimizer

Shell script package, no compilation. Runs once at boot (START=13, before network at START=20).

**Platform detection:** Fan trip-point tweaks run when `/proc/device-tree/compatible` matches `sdg-873[34]` (covers sdg-8733, sdg-8733a, sdg-8734). All other operations run on every Filogic platform.

**WED flow offload:** Handled by `/etc/hotplug.d/iface/20-filogic-wed-offload` (installed from `files/filogic-wed-offload.hotplug`), not the main script. Triggers on every `ifup` event — no interface filter. When WED is enabled on `mt7915e` or `mt7996e` and eligible devices exist, the script does `destroy table` then recreates the flowtable with whatever `eth*`, `br-*`, `lan*`, `wan*` interfaces currently exist. This means the flowtable grows correctly as interfaces (including VLAN sub-interfaces like `br-lan.1`, `br-lan.3`) come up one by one.

**Init ordering:** `START=13` — fan, ASPM and Wi-Fi queue tuning need no network, so the procd service runs right after `sysfsutils`/`sysctl` (both `START=11`).

**fq qdisc replacement:** The kernel auto-attaches `mq` (with `fq_codel` children) to multi-queue NICs regardless of `default_qdisc`. `/etc/hotplug.d/iface/15-filogic-fq-replace` (installed from `files/filogic-fq-replace.hotplug`) fires on every `ifup` and replaces `mq` or `fq_codel` root qdiscs with `fq` via `tc qdisc replace`. Only runs when BBR is the active congestion control algorithm. SQM-managed interfaces (cake, etc.) are untouched. The package depends on `tc-tiny` for the `tc` command.

## ethertype-sink

The package requires `KERNEL_SECCOMP_FILTER` and `jsonfilter`.
All listeners in `/etc/config/ethertype-sink` ship disabled. Each enabled listener specifies a Linux
device name and a four-digit hex EtherType such as `0x8899`. All subtypes
match. The init script checks arguments before procd registration, skips
duplicates, and warns about common protocols once per configuration load.
Keep protocol zero until bind. Lock the socket filter, drop privileges to
the nobody account, then install the seccomp allowlist. Extend that policy
only after testing the affected ABI. Link changes are monitored via
rtnetlink. procd restarts the daemon to resolve a changed interface.
Status checks packet socket ownership through /proc and reports seccomp
mode. It cannot independently verify the locked BPF instructions.

Run from `utils/ethertype-sink` on Linux with iproute2 and Python 3.
Keep synthetic traffic inside a disposable network and mount namespace.

```sh
make -C src
sh tests/test_init.sh
cc -std=c11 -O2 -Wall -Wextra -Werror tests/test_policy.c -o /tmp/test-sink-policy
/tmp/test-sink-policy
sudo unshare -nm sh -ec 'mount -t sysfs sysfs /sys; python3 tests/test_sink.py'
```

On OpenWrt, run `sh test_procd.sh br-lan.3` from a temporary directory
containing the extracted package and a copy of tests/test_procd.sh. Choose
the correct VLAN device for the router. This starts a temporary 0x8899
listener, tests status, termination, respawn and reload, then removes it.
Verified on Heimdall (br-lan.3) and Asbru (br-eth.3). ARMv7 and both MIPS32
byte orders have compile checks only.
