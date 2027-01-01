include $(TOPDIR)/rules.mk

PKG_NAME:=meshtern-agent
PKG_VERSION:=0.1.2
PKG_RELEASE:=1
ifeq ($(CONFIG_USE_APK)$(findstring -,$(PKG_VERSION)),)
  PKG_VERSION:=$(PKG_VERSION)-stable
endif
PKG_LICENSE:=AGPL-3.0-only LGPL-3.0-only

include $(INCLUDE_DIR)/package.mk

MESHTERN_SOURCE?=$(realpath $(CURDIR)/../../..)
RUST_TARGET:=$(ARCH)-unknown-linux-musl
RUST_ENV:=$(subst -,_,$(RUST_TARGET))

define Package/meshtern-agent
  SECTION:=net
  CATEGORY:=Network
  TITLE:=MeshTern edge agent
  DEPENDS:=@(x86_64||aarch64) +kmod-tun +ca-bundle +ip-full +ss +kmod-inet-diag +nftables-json +firewall4
endef

define Package/meshtern-agent/conffiles
/etc/config/meshtern
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	cd "$(MESHTERN_SOURCE)" && \
		CARGO_TARGET_DIR="$(PKG_BUILD_DIR)/target" \
		CC_$(RUST_ENV)="$(TARGET_CROSS)gcc" AR_$(RUST_ENV)="$(TARGET_CROSS)ar" \
		CARGO_TARGET_$(call toupper,$(RUST_ENV))_LINKER="$(TARGET_CROSS)gcc" \
		bash tools/cargo.sh build --locked -p meshtern --no-default-features \
			--features engine --bin meshtern-agent --profile release-lite --target $(RUST_TARGET)
endef

define Package/meshtern-agent/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/config $(1)/etc/init.d $(1)/usr/lib/meshtern
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release-lite/meshtern-agent $(1)/usr/bin/
	$(INSTALL_BIN) ./files/meshtern-enroll.sh $(1)/usr/bin/meshtern-enroll
	$(INSTALL_BIN) ./files/meshtern.init $(1)/etc/init.d/meshtern
	$(INSTALL_CONF) ./files/meshtern.config $(1)/etc/config/meshtern
	$(INSTALL_DATA) ./files/meshtern-common.sh $(1)/usr/lib/meshtern/config.sh
	bash "$(MESHTERN_SOURCE)/tools/edge-licenses.sh" "$(1)/usr/share/licenses/meshtern"
	$(foreach chain,forward srcnat,\
		$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/$(chain); \
		$(INSTALL_DATA) ./files/meshtern-$(chain).nft $(1)/usr/share/nftables.d/chain-pre/$(chain)/meshtern.nft;)
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/ruleset-pre $(1)/usr/share/nftables.d/chain-post/input $(1)/usr/share/nftables.d/chain-post/input_wan
	$(INSTALL_DATA) ./files/meshtern-sets.nft $(1)/usr/share/nftables.d/ruleset-pre/meshtern.nft
	$(INSTALL_DATA) ./files/meshtern-input.nft $(1)/usr/share/nftables.d/chain-post/input/meshtern.nft
	$(INSTALL_DATA) ./files/meshtern-wan.nft $(1)/usr/share/nftables.d/chain-post/input_wan/meshtern.nft
endef

$(eval $(call BuildPackage,meshtern-agent))
