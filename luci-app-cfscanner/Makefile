include $(TOPDIR)/rules.mk

LUCI_TITLE:=Cloudflare Scanner
LUCI_DESCRIPTION:=Native LuCI interface for the CFScanner edge IP scanner
LUCI_DEPENDS:=+cfscanner +rpcd
LUCI_PKGARCH:=all
PKG_LICENSE:=GPL-3.0-only
PKG_VERSION:=1.0.0
PKG_RELEASE:=2

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
