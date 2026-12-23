# openwrt-pkgs

Custom OpenWrt package feed for Filogic-based routers.

## Using this feed

Add to your OpenWrt build tree's `feeds.conf`:

```
src-git stoickish https://github.com/stoickish/openwrt-pkgs.git
```

Then install:

```bash
./scripts/feeds update stoickish
./scripts/feeds install -a -p stoickish
```

In `make menuconfig`, look under **Utilities** for `jitterentropy-rustrngd` and `filogic-optimizer`, and under **Network** for `ethertype-sink`.

## Packages

### jitterentropy-rustrngd

A Rust replacement for OpenWrt's `urngd`. It starts at `START=00` and injects 384 bits of entropy into `/dev/random` at startup and every 128 seconds thereafter. It runs [jitterentropy-library](https://github.com/smuellerDD/jitterentropy-library) with FIPS and NTG.1 enabled and requires a suitable hardware timer.

Use an OpenWrt build tree with the integrated Rust toolchain (`include/rust-package.mk`) and a Rust-supported target. To cache the library and all crates pinned in `Cargo.lock` before an offline build, run `make package/jitterentropy-rustrngd/download` from the OpenWrt root.

---

### filogic-optimizer

At boot, the optimizer sets PCIe ASPM to `powersave` and tunes Wi-Fi airtime and queue limits where supported. It also adjusts fan trip points on SDG-8733, SDG-8733a and SDG-8734 routers, identified through `/proc/device-tree/compatible`.

Two hotplug scripts run on every interface `ifup` event.

- When BBR is active, the first script replaces `mq` and `fq_codel` root queue disciplines with `fq`. It leaves other root disciplines such as CAKE untouched.
- When WED is enabled, the second script rebuilds the nftables `inet wed_offload` table for the available `eth*`, `br-*`, `lan*` and `wan*` devices, including matching VLANs.

---

### ethertype-sink

A passive listener for otherwise unhandled Ethernet protocols. Each listener matches one Linux device and one EtherType, including all subtypes. A locked socket filter discards the listener's copy of each frame. Other protocol handlers can still receive it.

The package requires kernel seccomp filtering (`KERNEL_SECCOMP_FILTER`). **No listeners are enabled by default.** To enable the example in `/etc/config/ethertype-sink`, set `interface` to the Linux device name, choose the four-digit hexadecimal EtherType and set `enabled` to `1`.

```uci
config listener 'realtek'
    option enabled '1'
    option interface 'br-lan.3'
    option ethertype '0x8899'
```

Apply the configuration and check the listener on the router.

```sh
/etc/init.d/ethertype-sink restart
/etc/init.d/ethertype-sink status
```
