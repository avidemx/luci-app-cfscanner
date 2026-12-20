include $(TOPDIR)/rules.mk

PKG_NAME:=cfscanner
PKG_VERSION:=1.6.0
PKG_RELEASE:=2
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=avidemx

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
CFSCANNER_PKG_DIR:=$(CURDIR)

include $(INCLUDE_DIR)/package.mk

define Package/cfscanner
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Cloudflare edge IP scanner engine
  URL:=https://github.com/MortezaBashsiz/CFScanner
  DEPENDS:=+ca-bundle
endef

define Package/cfscanner/description
  Go-based Cloudflare edge scanner with embedded Xray-core support.
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	test -s $(CFSCANNER_PKG_DIR)/files/cfscanner
	$(INSTALL_BIN) $(CFSCANNER_PKG_DIR)/files/cfscanner $(PKG_BUILD_DIR)/cfscanner
	$(INSTALL_DATA) $(CFSCANNER_PKG_DIR)/files/cf.local.iplist $(PKG_BUILD_DIR)/cf.local.iplist
	$(INSTALL_DATA) $(CFSCANNER_PKG_DIR)/../LICENSE $(PKG_BUILD_DIR)/LICENSE
endef

define Build/Compile
endef

define Package/cfscanner/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/cfscanner $(1)/usr/bin/cfscanner
	$(INSTALL_DIR) $(1)/usr/share/cfscanner
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/cf.local.iplist $(1)/usr/share/cfscanner/cf.local.iplist
endef

$(eval $(call BuildPackage,cfscanner))
