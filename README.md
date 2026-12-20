# luci-app-cfscanner

Native LuCI interface and OpenWrt service integration for
[MortezaBashsiz/CFScanner](https://github.com/MortezaBashsiz/CFScanner).

- `luci-app-cfscanner`: the single architecture-specific OpenWrt package containing
  the Go/Xray scanner executable, Cloudflare subnet list, native LuCI interface,
  rpcd ACL, UCI defaults and procd service.

The scanner supports VMess, Trojan and VLESS over WebSocket/TLS. Configure your
own endpoint and credential before starting a scan: VMess/VLESS use a UUID,
while Trojan uses its password. No demo credentials are bundled.

## Build matrix

The manual GitHub Actions workflow produces both package formats using matching
SDKs: OpenWrt 24.10.8 (`.ipk`) and OpenWrt 25.12.6 (`.apk`). Target architectures:
x86_64, aarch64_generic, aarch64_cortex-a53, arm_cortex-a7_neon-vfpv4 and
mipsel_24kc. Each target produces one architecture-specific `luci-app-cfscanner` package. The
workflow cross-compiles the Go/Xray engine for the target and embeds it directly
in that LuCI package before running the OpenWrt SDK build.

Builds are manual only. Use **Build OpenWrt 25 x86_64 (r2 test)** first to test
OpenWrt 25.12.6 x86_64. It produces one `luci-app-cfscanner` APK containing both
the LuCI application and its scanner engine. After the r2 package is validated
on the router, use **Build OpenWrt packages** for the full architecture matrix.

## LuCI

Open **Services → CFScanner → Dashboard** to start/stop scans, view the process
state, sorted results and recent logs. The scanner engine and LuCI interface are
installed together as one package; there is no separate `cfscanner` package or
`+cfscanner` dependency. Dashboard log, status and result polling
starts after the view is mounted and updates automatically every second while
the page is open. The single Start/Stop button
keeps a fixed position. **Clear Logs** beside Recent Logs empties the current
scanner log. **CFScanner → Settings** contains Connection, Scan Settings and
Speed Tests tabs; the Settings form uses the built-in LuCI Save/Save & Apply
controls without an extra dashboard navigation button.

The scanner process state is identified by the actual `/usr/bin/cfscanner`
executable, not by a generic process-name match. The subnet setting accepts a
file path, single IP or CIDR. The upstream subnet list is bundled by default.
Upload testing and fronting testing are disabled by default.

The app runs within LuCI; it does not create a separate web server. The procd
service stores runtime configuration under `/var/run/cfscanner`, results under
`/var/lib/cfscanner/results` and logs under `/var/log/cfscanner`.

## Manual UI testing without a package build

The following files can be copied to the router for a manual UI test:

- `luci-app-cfscanner/htdocs/luci-static/resources/view/cfscanner/index.js` →
  `/www/luci-static/resources/view/cfscanner/index.js`
- `luci-app-cfscanner/htdocs/luci-static/resources/view/cfscanner/settings.js` →
  `/www/luci-static/resources/view/cfscanner/settings.js`

For live polling, copy the updated Dashboard JavaScript. Clear LuCI's cache and
refresh the browser after copying:

```sh
rm -f /tmp/luci-indexcache*
```

The RPC handler and scanner launcher files are unchanged by this UI update.
They remain at `/usr/libexec/rpcd/cfscanner` and `/usr/bin/cfscanner-run`.

Do not overwrite an existing `/etc/config/cfscanner` during a UI-only update,
or saved credentials and settings may be lost.

**Important — Go binary version:** speed-test HTTP requests now use a separate
response-header timeout and total request deadline. A five-second network setup
grace is added to both budgets. With the example limits of 3 seconds maximum
latency and 2 seconds transfer time, the header deadline is 8 seconds and the
total request deadline is 10 seconds. This grace does not relax the configured
3-second latency acceptance threshold; candidates that exceed it still fail.
The changed timeout logic and its startup diagnostics take effect only after
rebuilding and installing the architecture-specific `/usr/bin/cfscanner`
executable. Copying LuCI files or Go
source does not update an already-installed binary. The latest Go source also
prints only whether a credential is configured; older binaries may still print
the actual UUID in their startup configuration. Rotate any credential exposed
in old logs. The GitHub workflow is intentionally manual and is not triggered
by pushes.

See [UPSTREAM.md](UPSTREAM.md) for source attribution and licensing details.
