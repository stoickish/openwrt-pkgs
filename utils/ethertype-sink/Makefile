include $(TOPDIR)/rules.mk

PKG_NAME:=ethertype-sink
PKG_VERSION:=0.1.0
PKG_RELEASE:=2
PKG_LICENSE:=ISC

include $(INCLUDE_DIR)/package.mk

define Package/ethertype-sink
  SECTION:=net
  CATEGORY:=Network
  DEPENDS:=@KERNEL_SECCOMP_FILTER @(aarch64||arm||armeb||i386||mips||mipsel||mips64||mips64el||riscv64||x86_64) +jsonfilter
  TITLE:=Passive listener for unhandled Ethernet protocols
endef

define Package/ethertype-sink/description
 Register a packet socket for a specific device and EtherType. A locked
 socket filter discards its copy without blocking other protocol handlers.
 No listeners are enabled by default.
endef

define Package/ethertype-sink/conffiles
/etc/config/ethertype-sink
endef

define Package/ethertype-sink/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ethertype-sink $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/ethertype-sink.init $(1)/etc/init.d/ethertype-sink
	$(INSTALL_CONF) ./files/ethertype-sink.config $(1)/etc/config/ethertype-sink
endef

$(eval $(call BuildPackage,ethertype-sink))
