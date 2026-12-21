include $(TOPDIR)/rules.mk

LUCI_TITLE:=Cloudflare Scanner
LUCI_DESCRIPTION:=Cloudflare edge IP scanner with embedded Go/Xray engine and native LuCI interface
LUCI_DEPENDS:=+rpcd +ca-bundle +unzip
PKG_LICENSE:=GPL-3.0-only
PKG_VERSION:=1.0.0
PKG_RELEASE:=16

# The package embeds the target-specific Go scanner executable.
LUCI_PKGARCH:=$(ARCH_PACKAGES)

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
