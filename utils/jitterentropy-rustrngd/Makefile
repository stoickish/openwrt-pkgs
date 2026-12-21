include $(TOPDIR)/rules.mk

PKG_NAME:=jitterentropy-rustrngd
PKG_VERSION:=0.2.0
PKG_RELEASE:=24

PKG_LICENSE:=BSD-3-Clause
PKG_MAINTAINER:=https://github.com/stoickish

# Jitterentropy C library — bundled and statically linked.
# -O0 is mandatory: optimization eliminates the timing jitter that provides entropy.
JENT_LIB_NAME:=jitterentropy-library
JENT_LIB_VERSION:=3.7.0
JENT_LIB_SOURCE:=$(JENT_LIB_NAME)-$(JENT_LIB_VERSION).tar.gz
JENT_LIB_SOURCE_URL:=https://github.com/smuellerDD/jitterentropy-library/archive/refs/tags/
JENT_LIB_URL_FILE:=v$(JENT_LIB_VERSION).tar.gz

JENT_LIB_HASH:=f5eaccc9d2977c83308651be9379f09f34348398f419e8f8b5bbd95928c777ed

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/rust-package.mk

define Download/jitterentropy-library
  FILE:=$(JENT_LIB_SOURCE)
  URL:=$(JENT_LIB_SOURCE_URL)
  URL_FILE:=$(JENT_LIB_URL_FILE)
  HASH:=$(JENT_LIB_HASH)
endef
$(eval $(call Download,jitterentropy-library))

define Package/jitterentropy-rustrngd
  SECTION:=utils
  CATEGORY:=Utilities
  DEPENDS:=$(RUST_PKG_DEPENDS)
  TITLE:=Jitter Entropy RNG Daemon (Rust, SP800-90B)
  URL:=https://github.com/stoickish/openwrt-pkgs
endef

define Package/jitterentropy-rustrngd/description
  Rust RNG daemon that feeds entropy into /dev/random using the jitterentropy
  library as its source. Designed to replace urngd. Enables jitterentropy's
  FIPS and BSI AIS 20/31 NTG.1 modes. Injects 384 bits on startup, then reseeds
  every 128 seconds.
endef

# Local sources have no vendor tarball. Use Cargo.lock for OpenWrt downloads.
JENT_CRATES:=$(shell awk -F '"' '/^name = / { n=$$2 } /^version = / { v=$$2 } /^checksum = / { print n ":" v ":" $$2 }' ./src/Cargo.lock)

crate_name = $(word 1,$(subst :, ,$(1)))
crate_dir = $(call crate_name,$(1))-$(word 2,$(subst :, ,$(1)))
crate_hash = $(word 3,$(subst :, ,$(1)))

define JentCrate
  define Download/jent-$(call crate_dir,$(1))
    FILE:=$(call crate_dir,$(1)).crate
    URL:=https://static.crates.io/crates/$(call crate_name,$(1))
    HASH:=$(call crate_hash,$(1))
  endef
  $$(eval $$(call Download,jent-$(call crate_dir,$(1))))
endef
$(foreach crate,$(JENT_CRATES),$(eval $(call JentCrate,$(crate))))

define UnpackCrate
	$(TAR) -xzf "$(DL_DIR)/$(call crate_dir,$(1)).crate" -C "$(PKG_BUILD_DIR)/vendor"; \
	printf '{"package":"%s","files":{}}\n' "$(call crate_hash,$(1))" \
		> "$(PKG_BUILD_DIR)/vendor/$(call crate_dir,$(1))/.cargo-checksum.json";
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/vendor $(PKG_BUILD_DIR)/.cargo
	set -e; $(foreach crate,$(JENT_CRATES),$(call UnpackCrate,$(crate)))
	printf '%s\n' '[source.crates-io]' 'replace-with = "vendored-sources"' \
		'[source.vendored-sources]' 'directory = "vendor"' \
		> $(PKG_BUILD_DIR)/.cargo/config.toml
	mkdir -p $(PKG_BUILD_DIR)/jitterentropy-library
	$(TAR) -xzf $(DL_DIR)/$(JENT_LIB_SOURCE) \
		-C $(PKG_BUILD_DIR)/jitterentropy-library \
		--strip-components=1
endef

define Package/jitterentropy-rustrngd/install
	$(INSTALL_DIR) $(1)/sbin
	$(INSTALL_BIN) \
		$(PKG_INSTALL_DIR)/bin/$(PKG_NAME) \
		$(1)/sbin/$(PKG_NAME)
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) \
		./files/$(PKG_NAME).init \
		$(1)/etc/init.d/$(PKG_NAME)
endef

$(eval $(call RustBinPackage,jitterentropy-rustrngd))

# Post-build: compute the HMAC-SHA3-512 digest over executable load segments
# and patch it into the binary's integrity block.  Must run AFTER Build/Compile/Cargo
# (which produces the binary at PKG_INSTALL_DIR) and BEFORE BuildPackage uses it.
JENT_RNGRD_VERSION:=$(PKG_VERSION)
JENT_RNGRD_RELEASE:=$(PKG_RELEASE)
export JENT_RNGRD_VERSION JENT_RNGRD_RELEASE JENT_LIB_VERSION

define Build/Compile
	+$$(call Build/Compile/Cargo)
	python3 $(PKG_BUILD_DIR)/scripts/patch-integrity.py $(PKG_INSTALL_DIR)/bin/$(PKG_NAME)
endef

$(eval $(call BuildPackage,jitterentropy-rustrngd))
