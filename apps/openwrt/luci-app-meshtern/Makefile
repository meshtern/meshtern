include $(TOPDIR)/rules.mk

PKG_VERSION:=0.1.2
PKG_RELEASE:=1
ifeq ($(CONFIG_USE_APK)$(findstring -,$(PKG_VERSION)),)
  PKG_VERSION:=$(PKG_VERSION)-stable
endif
PKG_LICENSE:=AGPL-3.0-only
LUCI_TITLE:=LuCI support for MeshTern
LUCI_DEPENDS:=+meshtern-agent +luci-base +rpcd +jsonfilter +openssl-util
LUCI_PKGARCH:=all

define Build/Prepare/luci-app-meshtern
	chmod 0755 $(PKG_BUILD_DIR)/root/usr/libexec/rpcd/meshtern
endef

include $(TOPDIR)/feeds/luci/luci.mk
