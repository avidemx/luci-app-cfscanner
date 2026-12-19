# luci-app-cfscanner

Native LuCI interface and OpenWrt service integration for
[MortezaBashsiz/CFScanner](https://github.com/MortezaBashsiz/CFScanner).

- `cfscanner`: architecture-specific Go scanner engine with Xray-core support.
- `luci-app-cfscanner`: architecture-independent native LuCI interface, rpcd ACL,
  UCI settings and procd service.

The scanner runs in Xray/VMess/WebSocket/TLS mode. Configure your own VMess UUID
and Cloudflare-proxied host before starting a scan. No demo credentials are bundled.

## Build matrix

The manual GitHub Actions workflow produces both package formats using matching
SDKs: OpenWrt 24.10.8 (`.ipk`) and OpenWrt 25.12.6 (`.apk`). Target architectures:
x86_64, aarch64_generic, aarch64_cortex-a53, arm_cortex-a7_neon-vfpv4 and
mipsel_24kc. Each target is supported only after both the Go cross-build and
OpenWrt SDK package build pass.

Open **Actions → Build OpenWrt packages → Run workflow** to generate artifacts.
Install the matching `cfscanner` engine package first, followed by
`luci-app-cfscanner`.

## LuCI

Open **Network → CFScanner** to start/stop scans and view status, sorted results
and recent logs. **CFScanner → Settings** configures the endpoint, subnet source,
threads, retries and speed/latency tests.

The subnet setting accepts a file path, single IP or CIDR. The upstream subnet
list is bundled by default. Upload testing and fronting testing are disabled by
default.

The app runs within LuCI; it does not create a separate web server. The procd
service stores runtime configuration under `/var/run/cfscanner`, results under
`/var/lib/cfscanner/results` and logs under `/var/log/cfscanner`.

See [UPSTREAM.md](UPSTREAM.md) for source attribution and licensing details.
