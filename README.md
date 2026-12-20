# luci-app-cfscanner

Native LuCI interface and OpenWrt service integration for
[MortezaBashsiz/CFScanner](https://github.com/MortezaBashsiz/CFScanner).

- `luci-app-cfscanner`: the single architecture-specific OpenWrt package containing
  the Go/Xray scanner executable, Cloudflare subnet list, native LuCI interface,
  rpcd ACL, UCI defaults and procd service.

The scanner supports VMess, Trojan and VLESS over WebSocket/TLS. Configure your
own endpoint and credential before starting a scan: VMess/VLESS use a UUID,
while Trojan uses its password. No demo credentials are bundled.
